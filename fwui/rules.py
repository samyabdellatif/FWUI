"""Rule text conversion, plain-language summaries, and wizard validation."""
import ipaddress
import re
import shlex

from .constants import ACTIONS, NFT_RE, SERVICES, VERB

# Convert the advanced form into native firewall rule text
def build(backend, values, family):
    get = lambda key: values.get(key, "").strip()
    action, proto, target, output = get("action"), get("proto"), get("target"), []
    quote = lambda value: '"' + value.replace('"', "'") + '"'
    ports = [key for key in ("sport", "dport") if get(key)]
    if backend == "iptables":
        for key, flag in (("src", "-s"), ("dst", "-d"), ("iif", "-i"), ("oif", "-o"), ("proto", "-p")):
            if get(key): output += [flag, get(key)]
        if ports:
            multi = any("," in get(key) for key in ports)
            output += ["-m", "multiport" if multi else proto]
            for key in ports: output += [f"--{key}" + ("s" if multi else ""), get(key).replace("-", ":")]
        if get("comment"): output += ["-m", "comment", "--comment", quote(get("comment"))]
        if get("state"): output += ["-m", "conntrack", "--ctstate", get("state").upper()]
        if get("limit"): output += ["-m", "limit", "--limit", get("limit")]
        if action:
            output += ["-j", target if action == "jump" else action.upper()]
            if action == "log" and get("prefix"): output += ["--log-prefix", quote(get("prefix"))]
            flag = {"snat": "--to-source", "dnat": "--to-destination", "redirect": "--to-ports"}.get(action)
            if flag and target: output += [flag, target]
    else:
        for key, field in (("iif", "iifname"), ("oif", "oifname")):
            if get(key): output.append(f"{field} {quote(get(key))}")
        for key, field in (("src", "saddr"), ("dst", "daddr")):
            if get(key): output.append(f"{'ip6' if ':' in get(key) else 'ip'} {field} {get(key)}")
        for key in ports:
            port = get(key)
            rendered = "{ %s }" % ", ".join(x.strip() for x in port.split(",")) if "," in port else port
            output.append(f"{proto or 'tcp'} {key} {rendered}")
        if proto and not ports: output.append("meta l4proto " + proto)
        if get("state"): output.append("ct state " + get("state").lower())
        if get("limit"): output.append("limit rate " + get("limit"))
        if get("counter"): output.append("counter")
        if action == "log": output.append("log" + (f" prefix {quote(get('prefix'))}" if get("prefix") else ""))
        elif action in ("snat", "dnat"): output.append(f"{action} to {target}")
        elif action == "redirect": output.append("redirect" + (f" to :{target}" if target else ""))
        elif action == "jump": output.append("jump " + target)
        elif action: output.append(action)
        if get("comment"): output.append("comment " + quote(get("comment")))
    return " ".join(output)

# Parse native text only when the form can represent it exactly
def parse(backend, text, family):
    values = {}
    if backend == "nftables":
        for key, pattern in NFT_RE.items():
            match = re.search(pattern, text)
            if match: values[key] = next(x for x in match.groups() if x).strip("{} ")
        return values, build(backend, values, family) == text
    flags = {"-s": "src", "-d": "dst", "-i": "iif", "-o": "oif", "-p": "proto",
             "--sport": "sport", "--dport": "dport", "--sports": "sport", "--dports": "dport",
             "--ctstate": "state", "--limit": "limit", "--comment": "comment",
             "--log-prefix": "prefix", "-j": "action", "--to-source": "target",
             "--to-destination": "target", "--to-ports": "target"}
    tokens = shlex.split(text)
    for flag, value in zip(tokens, tokens[1:]):
        if flag in flags: values[flags[flag]] = value
    action = values.get("action", "")
    if action:
        if action.lower() in ACTIONS: values["action"] = action.lower()
        else: values["action"], values["target"] = "jump", action
    return values, sorted(shlex.split(build(backend, values, family))) == sorted(tokens)

# Describe only understood base chains and rule forms
def hook_of(chain):
    if chain.get("hook"): return chain["hook"]
    if chain.get("fam") in ("ipv4", "ipv6") and chain.get("table") == "filter":
        name = chain.get("chain", "").lower()
        return name if name in ("input", "output", "forward", "prerouting", "postrouting") else ""
    return ""

def describe(backend, rule, hook):
    text = rule["text"]
    if text in ("ip protocol icmp accept", "ip6 nexthdr ipv6-icmp accept"):
        return "Allow network diagnostics (ping)", True
    try: values, exact = parse(backend, text, rule["fam"])
    except ValueError: return None, False
    allowed = {"action", "proto", "src", "dst", "dport", "iif", "oif", "state", "comment", "counter"}
    if (not exact or hook not in ("input", "output") or set(values) - allowed or
            values.get("action") not in VERB):
        return None, False
    keys = set(values) - {"action", "comment", "counter"}
    state = set(values.get("state", "").lower().split(","))
    if keys == {"state"} and state == {"established", "related"} and values["action"] == "accept":
        return "Allow replies to connections already started", True
    if keys == {"state"} and state == {"invalid"} and values["action"] != "accept":
        return "Block invalid traffic", True
    if keys == {"iif"} and values["iif"] == "lo" and values["action"] == "accept":
        return "Allow programs on this computer to talk to each other", True
    source, destination, preposition = ("src", "dst", "from") if hook == "input" else ("dst", "src", "to")
    if keys & {"state", "iif", "oif", destination}: return None, False
    port = ",".join(p.strip() for p in values.get("dport", "").replace("{", "").replace("}", "").split(","))
    proto = values.get("proto", "")
    service = next((name for name, spec in SERVICES.items()
                    if name != "All traffic" and spec == (proto, port) and spec), None)
    traffic = service or " ".join(x for x in (proto.upper(), f"port {port}" if port else "") if x) or "all traffic"
    direction = "incoming" if hook == "input" else "outgoing"
    address = f" {preposition} {values[source]}" if source in values else ""
    return f"{VERB[values['action']]} {direction}: {traffic}{address}", False

# Validate website names and port selections before generating rules
def normalize_domains(raw):
    domains = []
    for item in re.split(r"[\s,]+", raw.strip()):
        if not item: continue
        try: domain = item.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as e: raise ValueError(f"Invalid website name: {item}") from e
        try: ipaddress.ip_address(domain)
        except ValueError: pass
        else: raise ValueError(f"Enter a website name, not an IP address: {item}")
        labels = domain.split(".")
        if (len(domain) > 253 or len(labels) < 2 or
                any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
            raise ValueError(f"Enter a website name, not a URL or IP address: {item}")
        if domain not in domains: domains.append(domain)
    if not domains: raise ValueError("Enter at least one website name.")
    return domains

def normalize_ports(raw):
    ports = []
    for item in raw.replace(" ", "").split(","):
        match = re.fullmatch(r"(\d+)(?:-(\d+))?", item)
        if not match: raise ValueError("Use port numbers from 1 to 65535, separated by commas.")
        first = int(match[1]); last = int(match[2] or first)
        if not 1 <= first <= last <= 65535: raise ValueError("Port ranges must be between 1 and 65535.")
        ports.append(str(first) if first == last else f"{first}-{last}")
    if not ports: raise ValueError("Enter at least one port.")
    if len(ports) > 15: raise ValueError("Enter no more than 15 ports or ranges.")
    return ",".join(ports)

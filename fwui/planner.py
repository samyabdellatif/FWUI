"""Plan beginner-mode firewall rules without choosing arbitrary chains."""
import ipaddress

from .constants import SERVICES
from .rules import build, describe, hook_of, normalize_ports

# Resolve each rule to one unambiguous writable base chain
def simple_targets(chains, hook, version):
    candidates = [chain for chain in chains if not chain["ro"] and hook_of(chain) == hook]
    inet = [chain for chain in candidates if chain["fam"] == "inet"]
    if inet:
        if len(inet) != 1: raise ValueError("Several suitable chains exist. Use Advanced mode to choose one.")
        return inet
    if version:
        families = ("ipv4", "ip") if version == 4 else ("ipv6", "ip6")
        found = [chain for chain in candidates if chain["fam"] in families]
        if len(found) != 1:
            raise ValueError("No single suitable chain is available. Use Advanced mode to inspect the firewall.")
        return found
    selected = []
    for families in (("ipv4", "ip"), ("ipv6", "ip6")):
        found = [chain for chain in candidates if chain["fam"] in families]
        if len(found) > 1: raise ValueError("Several suitable chains exist. Use Advanced mode to choose one.")
        selected.extend(found)
    if not selected:
        raise ValueError("No suitable incoming or outgoing chain exists. Use Advanced mode to inspect the firewall.")
    return selected

# Validate a wizard selection and return atomic rule changes plus plain-language review
def plan_connection(backend, chains, rules, action, direction, service, proto, port_text, address_text):
    proto = "any" if proto == "Both (TCP and UDP)" else proto.lower()
    address, version = address_text.strip(), 0
    if address:
        if "%" in address: raise ValueError("Enter an IP address without an interface scope.")
        try: network = ipaddress.ip_network(address, strict=False)
        except ValueError as error:
            raise ValueError("Enter an IP address or network, such as 192.168.1.0/24.") from error
        address, version = str(network), network.version
    service_proto, ports = SERVICES[service] or (proto, normalize_ports(port_text))
    if service == "Custom port" and proto not in ("tcp", "udp", "any"):
        raise ValueError("Choose TCP, UDP, or both for a custom port.")
    if ports and not service_proto: raise ValueError("Choose TCP or UDP when specifying a port.")
    protocols = ("tcp", "udp") if service == "Custom port" and proto == "any" else (service_proto,)
    hook = "input" if direction == "Incoming" else "output"
    targets = simple_targets(chains, hook, version)
    action_text = "Block" if action == "Block" else "Allow"
    protocol_name = "TCP and UDP" if proto == "any" else proto.upper()
    traffic = service if service != "Custom port" else f"{protocol_name} port {ports}"
    if service == "All traffic": traffic = "all traffic"
    where = f" {'from' if hook == 'input' else 'to'} {address}" if address else ""
    summary = f"{action_text} {direction.lower()}: {traffic}{where}"
    changes, technical, warnings = [], [], []
    for chain in targets:
        chain_rules = [rule for rule in rules if all(rule[key] == chain[key] for key in ("fam", "table", "chain"))]
        descriptions = [describe(backend, rule, hook) for rule in chain_rules]
        first_custom = next((rule for rule, (_, system) in zip(chain_rules, descriptions) if not system), None)
        op, rule_id = ("insert", first_custom["id"]) if first_custom else ("add", 0)
        if any(not text and not system for text, system in descriptions):
            warnings.append("This chain contains advanced rules FWUI cannot explain; the new rule goes ahead of them.")
        for rule_proto in protocols:
            values = {"action": "drop" if action == "Block" else "accept",
                      "proto": rule_proto, "dport": ports, "comment": "Created by FWUI"}
            if address: values["src" if hook == "input" else "dst"] = address
            text = build(backend, values, chain["fam"])
            changes.append(dict(op=op, fam=chain["fam"], table=chain["table"], chain=chain["chain"],
                                text=text, id=rule_id))
            technical.append(f"{chain['fam']} {chain['table']} {chain['chain']}: {text}")
    families = {chain["fam"] for chain in targets}
    if not version and "inet" not in families and len(families) == 1:
        name = "IPv4" if families & {"ipv4", "ip"} else "IPv6"
        warnings.append(f"Only a suitable {name} chain exists; other IP versions are not covered.")
    if action == "Block" and service == "All traffic" and not address:
        warnings.append("Blocking all incoming traffic may disconnect remote access." if direction == "Incoming"
                        else "Blocking all outgoing traffic will disconnect this device from the network.")
    has_system = any(describe(backend, rule, hook)[1] for chain in targets for rule in rules
                     if all(rule[key] == chain[key] for key in ("fam", "table", "chain")))
    if has_system:
        warnings.append("Existing essential connectivity rules stay ahead of this rule.")
    if action == "Allow":
        warnings.append("An Allow rule in one chain may still be blocked by another firewall rule.")
    return changes, summary, technical, "\n".join(dict.fromkeys(warnings))

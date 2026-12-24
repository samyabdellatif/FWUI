"""Firewall command execution, detection, and state readers."""
import os
import re
import shutil
import subprocess

from .constants import FAM

# Keep privileged firewall tools discoverable in graphical launch environments
os.environ["PATH"] = "/usr/sbin:/sbin:/usr/bin:/bin"

# Execute firewall commands and discover installed managers
def run(args, data=None):
    p = subprocess.run(args, input=data, capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(p.stderr.strip() or "command failed: " + args[0])
    return p.stdout

def quiet(args):
    try: return run(args).strip()
    except Exception: return ""

def detect():
    tools = [t for t in ("nft", "iptables") if shutil.which(t)]
    managers = []
    if quiet(["systemctl", "is-active", "firewalld"]) == "active": managers.append("firewalld")
    try:
        if "ENABLED=yes" in open("/etc/ufw/ufw.conf").read(): managers.append("ufw")
    except OSError: pass
    return tools, managers

# Read nftables and iptables chains into a common representation
def read_nft():
    chains, rules = [], []
    for line in run(["nft", "list", "tables"]).splitlines():
        fam, table = line.split()[1:3]
        text = run(["nft", "-a", "list", "table", fam, table])
        readonly = "xt " in text or "# xt_" in text or "iptables-nft" in text
        current = None
        for line in map(str.strip, text.splitlines()):
            match = re.match(r"chain (\S+) \{", line)
            if match:
                current = dict(fam=fam, table=table, chain=match[1], policy="", ro=readonly)
                chains.append(current)
            elif line == "}": current = None
            elif current and line.startswith("type "):
                policy = re.search(r"policy (\w+)", line)
                hook = re.search(r"\bhook\s+(\w+)", line)
                current["policy"] = policy[1] if policy else "accept"
                current["hook"] = hook[1] if hook else ""
            elif current:
                match = re.match(r"(.*) # handle (\d+)$", line)
                if match:
                    text = re.sub(r"counter packets \d+ bytes \d+", "counter", match[1])
                    rules.append(dict(current, id=int(match[2]), text=text))
    return chains, rules

def read_ipt():
    chains, rules = [], []
    for family, command in FAM.items():
        if not shutil.which(command): continue
        for table in ("filter", "nat", "mangle", "raw"):
            try: output = run([command, "-w", "-t", table, "-S"])
            except RuntimeError:
                if table == "filter" and family == "ipv4": raise
                continue
            counts = {}
            for line in output.splitlines():
                op, chain, *rest = line.split(" ", 2)
                hook = chain.lower() if table == "filter" and chain.lower() in (
                    "input", "output", "forward", "prerouting", "postrouting") else ""
                base = dict(fam=family, table=table, chain=chain, ro=False, hook=hook)
                if op in ("-P", "-N"):
                    chains.append(dict(base, policy=rest[0].lower() if op == "-P" else ""))
                elif op == "-A":
                    counts[chain] = counts.get(chain, 0) + 1
                    rules.append(dict(base, id=counts[chain], text=rest[0] if rest else ""))
    return chains, rules

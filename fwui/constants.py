"""Shared defaults and vocabularies used by the app."""

# Backend and transaction settings
FAM = {"ipv4": "iptables", "ipv6": "ip6tables"}
WAIT = 20
HOSTS_FILE = "/etc/hosts"

# Advanced rule editor
FIELDS = [("action", "Action"), ("proto", "Protocol"), ("src", "Source IP/CIDR"), ("dst", "Destination IP/CIDR"),
          ("sport", "Source port(s)"), ("dport", "Dest. port(s)"), ("iif", "In interface"), ("oif", "Out interface"),
          ("state", "Conn. state"), ("limit", "Rate (e.g. 5/minute)"), ("prefix", "Log prefix"),
          ("target", "NAT to / port / chain"), ("comment", "Comment"), ("counter", "Counter (nft, yes)")]
ACTIONS = ["accept", "drop", "reject", "log", "masquerade", "snat", "dnat", "redirect", "jump", "return"]

# Simple mode service names
SERVICES = {
    "All traffic": ("", ""),
    "Web (HTTP and HTTPS)": ("tcp", "80,443"),
    "Secure web (HTTPS)": ("tcp", "443"),
    "Remote access (SSH)": ("tcp", "22"),
    "Remote desktop": ("tcp", "3389"),
    "Custom port": None,
}
VERB = {"accept": "Allow", "drop": "Block", "reject": "Block"}

# Recognized nftables rule components
NFT_RE = dict(iif=r'iifname "([^"]*)"', oif=r'oifname "([^"]*)"', src=r"ip6? saddr (\S+)", dst=r"ip6? daddr (\S+)",
    sport=r"(?:tcp|udp|sctp) sport (\{[^}]*\}|\S+)", dport=r"(?:tcp|udp|sctp) dport (\{[^}]*\}|\S+)",
    proto=r"(?:meta l4proto (\w+)|\b(tcp|udp|sctp) [sd]port)", state=r"ct state (\S+)", limit=r"limit rate (\d+/\w+)",
    counter=r"\b(counter)\b", prefix=r'log prefix "([^"]*)"', comment=r'comment "([^"]*)"',
    action=r"\b(accept|drop|reject|log|masquerade|snat|dnat|redirect|jump|return)\b",
    target=r"(?:snat to|dnat to|redirect to :|jump) ?(\S+)")

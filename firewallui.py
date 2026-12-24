#!/usr/bin/env python3
"""Firewall UI: small Tk front end for nftables and iptables. MIT License."""
import json, os, re, shlex, shutil, subprocess, sys, threading
os.environ["PATH"] = "/usr/sbin:/sbin:/usr/bin:/bin"
FAM = {"ipv4": "iptables", "ipv6": "ip6tables"}
WAIT = 20  # seconds before an unconfirmed change is rolled back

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
    mgr = []
    if quiet(["systemctl", "is-active", "firewalld"]) == "active": mgr.append("firewalld")
    try:
        if "ENABLED=yes" in open("/etc/ufw/ufw.conf").read(): mgr.append("ufw")
    except OSError: pass
    return tools, mgr

# ---------- privileged helper ----------
def read_nft():
    chains, rules = [], []
    for line in run(["nft", "list", "tables"]).splitlines():
        fam, tab = line.split()[1:3]
        text = run(["nft", "-a", "list", "table", fam, tab])
        ro = "xt " in text or "# xt_" in text or "iptables-nft" in text
        cur = None
        for s in map(str.strip, text.splitlines()):
            m = re.match(r"chain (\S+) \{", s)
            if m:
                cur = dict(fam=fam, table=tab, chain=m[1], policy="", ro=ro); chains.append(cur)
            elif s == "}": cur = None
            elif cur and s.startswith("type "):
                p = re.search(r"policy (\w+)", s); cur["policy"] = p[1] if p else "accept"
            elif cur:
                m = re.match(r"(.*) # handle (\d+)$", s)
                if m:
                    t = re.sub(r"counter packets \d+ bytes \d+", "counter", m[1])
                    rules.append(dict(cur, id=int(m[2]), text=t))
    return chains, rules

def read_ipt():
    chains, rules = [], []
    for fam, cmd in FAM.items():
        if not shutil.which(cmd): continue
        for tab in ("filter", "nat", "mangle", "raw"):
            try: out = run([cmd, "-w", "-t", tab, "-S"])
            except RuntimeError:
                if tab == "filter" and fam == "ipv4": raise
                continue
            count = {}
            for line in out.splitlines():
                op, chain, *rest = line.split(" ", 2)
                base = dict(fam=fam, table=tab, chain=chain, ro=False)
                if op in ("-P", "-N"):
                    chains.append(dict(base, policy=rest[0].lower() if op == "-P" else ""))
                elif op == "-A":
                    count[chain] = count.get(chain, 0) + 1
                    rules.append(dict(base, id=count[chain], text=rest[0] if rest else ""))
    return chains, rules

class Helper:
    pending = timer = None
    lock = threading.Lock()

    def snapshot(self, b, fam, tab):
        if b == "iptables":
            saved = run([FAM[fam] + "-save", "-t", tab])
            return lambda: run([FAM[fam] + "-restore"], saved)
        try: saved = run(["nft", "list", "table", fam, tab])
        except RuntimeError: saved = ""
        script = f"add table {fam} {tab}\ndelete table {fam} {tab}\n{saved}"
        return lambda: run(["nft", "-f", "-"], script)

    def rollback(self):
        with self.lock:
            if self.pending:
                self.timer.cancel(); self.pending(); self.pending = None

    def commit(self):
        with self.lock:
            if not self.pending: raise RuntimeError("Too late: the change was already rolled back.")
            self.timer.cancel(); self.pending = None

    def change(self, b, op, fam, table, chain, text="", id=0, extra=""):
        for n in (fam, table, chain):
            if not re.fullmatch(r"[A-Za-z0-9_][\w.-]*", n): raise RuntimeError("Invalid name: " + n)
        if "\n" in text or (b == "nftables" and ";" in text): raise RuntimeError("One rule only (no ';').")
        if self.pending: raise RuntimeError("Confirm or revert the previous change first.")
        undo = self.snapshot(b, fam, table)
        try:
            if b == "nftables":
                at = f"{fam} {table} {chain}"
                s = {"add": f"add rule {at} {text}",
                     "insert": f"insert rule {at} position {id} {text}",
                     "replace": f"replace rule {at} handle {id} {text}",
                     "delete": f"delete rule {at} handle {id}",
                     "policy": f"chain {at} {{ policy {text}; }}",
                     "newchain": f"add table {fam} {table}\nadd chain {at}" +
                                 (f" {{ {extra} policy accept; }}" if extra else ""),
                     "delchain": f"flush chain {at}\ndelete chain {at}"}.get(op)
                if op == "move":  # extra = (neighbour handle, direction)
                    other, way = extra
                    verb = "insert" if way < 0 else "add"
                    s = f"delete rule {at} handle {id}\n{verb} rule {at} position {other} {text}"
                run(["nft", "-f", "-"], s + "\n")
            else:
                base = [FAM[fam], "-w", "-t", table]
                spec = shlex.split(text)
                if op == "add": run(base + ["-A", chain] + spec)
                elif op == "insert": run(base + ["-I", chain, str(id)] + spec)
                elif op == "replace": run(base + ["-R", chain, str(id)] + spec)
                elif op == "delete": run(base + ["-D", chain, str(id)])
                elif op == "policy": run(base + ["-P", chain, text.upper()])
                elif op == "newchain": run(base + ["-N", chain])
                elif op == "delchain": run(base + ["-F", chain]); run(base + ["-X", chain])
                elif op == "move":
                    run(base + ["-D", chain, str(id)])
                    run(base + ["-I", chain, str(id + extra[1])] + spec)
        except Exception:
            undo(); raise
        self.pending = undo
        self.timer = threading.Timer(WAIT, self.rollback); self.timer.start()

    def save(self, b):
        if b == "nftables":
            path = "/etc/sysconfig/nftables.conf" if os.path.isdir("/etc/sysconfig") else "/etc/nftables.conf"
            chains, _ = read_nft()
            out = {path: "#!/usr/sbin/nft -f\n"}
            for f, t in sorted({(c["fam"], c["table"]) for c in chains if not c["ro"]}):
                out[path] += f"add table {f} {t}\ndelete table {f} {t}\n" + run(["nft", "list", "table", f, t])
        else:
            if os.path.isdir("/etc/sysconfig"): paths = ["/etc/sysconfig/iptables", "/etc/sysconfig/ip6tables"]
            elif os.path.isdir("/etc/iptables") and os.path.exists("/etc/arch-release"):
                paths = ["/etc/iptables/iptables.rules", "/etc/iptables/ip6tables.rules"]
            else: paths = ["/etc/iptables/rules.v4", "/etc/iptables/rules.v6"]
            out = {p: run([c + "-save"]) for p, c in zip(paths, FAM.values()) if shutil.which(c)}
        for p, data in out.items():
            os.makedirs(os.path.dirname(p), exist_ok=True)
            if os.path.exists(p): shutil.copy2(p, p + ".bak")
            with open(p, "w") as f: f.write(data)
        return "Saved to " + ", ".join(out)

    def serve(self):
        for line in sys.stdin:
            try:
                q = json.loads(line); op = q.pop("cmd")
                if op == "read":
                    c, r = read_nft() if q["b"] == "nftables" else read_ipt()
                    res = dict(chains=c, rules=r)
                elif op in ("change", "save", "commit", "rollback"):
                    res = getattr(self, op)(**q)
                else: raise RuntimeError("unknown command")
                reply = dict(ok=True, res=res)
            except Exception as e:
                reply = dict(ok=False, res=str(e))
            print(json.dumps(reply), flush=True)
        self.rollback()  # GUI closed or died with a change unconfirmed

# ---------- rule form <-> rule text ----------
FIELDS = [("action", "Action"), ("proto", "Protocol"), ("src", "Source IP/CIDR"), ("dst", "Destination IP/CIDR"),
          ("sport", "Source port(s)"), ("dport", "Dest. port(s)"), ("iif", "In interface"), ("oif", "Out interface"),
          ("state", "Conn. state"), ("limit", "Rate (e.g. 5/minute)"), ("prefix", "Log prefix"),
          ("target", "NAT to / port / chain"), ("comment", "Comment"), ("counter", "Counter (nft, yes)")]
ACTIONS = ["accept", "drop", "reject", "log", "masquerade", "snat", "dnat", "redirect", "jump", "return"]

def build(b, v, fam):
    g = lambda k: v.get(k, "").strip()
    a, pr, t, out = g("action"), g("proto"), g("target"), []
    q = lambda s: '"' + s.replace('"', "'") + '"'
    ports = [k for k in ("sport", "dport") if g(k)]
    if b == "iptables":
        for k, f in (("src", "-s"), ("dst", "-d"), ("iif", "-i"), ("oif", "-o"), ("proto", "-p")):
            if g(k): out += [f, g(k)]
        if ports:
            multi = any("," in g(k) for k in ports)
            out += ["-m", "multiport" if multi else pr]
            for k in ports: out += [f"--{k}" + ("s" if multi else ""), g(k).replace("-", ":")]
        if g("comment"): out += ["-m", "comment", "--comment", q(g("comment"))]
        if g("state"): out += ["-m", "conntrack", "--ctstate", g("state").upper()]
        if g("limit"): out += ["-m", "limit", "--limit", g("limit")]
        if a:
            out += ["-j", t if a == "jump" else a.upper()]
            if a == "log" and g("prefix"): out += ["--log-prefix", q(g("prefix"))]
            flag = {"snat": "--to-source", "dnat": "--to-destination", "redirect": "--to-ports"}.get(a)
            if flag and t: out += [flag, t]
    else:
        for k, f in (("iif", "iifname"), ("oif", "oifname")):
            if g(k): out.append(f"{f} {q(g(k))}")
        for k, f in (("src", "saddr"), ("dst", "daddr")):
            if g(k): out.append(f"{'ip6' if ':' in g(k) else 'ip'} {f} {g(k)}")
        for k in ports:
            p = g(k)
            out.append(f"{pr or 'tcp'} {k} " + ("{ %s }" % ", ".join(x.strip() for x in p.split(",")) if "," in p else p))
        if pr and not ports: out.append("meta l4proto " + pr)
        if g("state"): out.append("ct state " + g("state").lower())
        if g("limit"): out.append("limit rate " + g("limit"))
        if g("counter"): out.append("counter")
        if a == "log": out.append("log" + (f" prefix {q(g('prefix'))}" if g("prefix") else ""))
        elif a in ("snat", "dnat"): out.append(f"{a} to {t}")
        elif a == "redirect": out.append("redirect" + (f" to :{t}" if t else ""))
        elif a == "jump": out.append("jump " + t)
        elif a: out.append(a)
        if g("comment"): out.append("comment " + q(g("comment")))
    return " ".join(out)

NFT_RE = dict(iif=r'iifname "([^"]*)"', oif=r'oifname "([^"]*)"', src=r"ip6? saddr (\S+)", dst=r"ip6? daddr (\S+)",
    sport=r"(?:tcp|udp|sctp) sport (\{[^}]*\}|\S+)", dport=r"(?:tcp|udp|sctp) dport (\{[^}]*\}|\S+)",
    proto=r"(?:meta l4proto (\w+)|\b(tcp|udp|sctp) [sd]port)", state=r"ct state (\S+)", limit=r"limit rate (\d+/\w+)",
    counter=r"\b(counter)\b", prefix=r'log prefix "([^"]*)"', comment=r'comment "([^"]*)"',
    action=r"\b(accept|drop|reject|log|masquerade|snat|dnat|redirect|jump|return)\b",
    target=r"(?:snat to|dnat to|redirect to :|jump) ?(\S+)")

def parse(b, text, fam):
    """Return (values, exact). exact=False means the form cannot express the rule."""
    v = {}
    if b == "nftables":
        for k, rx in NFT_RE.items():
            m = re.search(rx, text)
            if m: v[k] = next(x for x in m.groups() if x).strip("{} ")
        return v, build(b, v, fam) == text
    flags = {"-s": "src", "-d": "dst", "-i": "iif", "-o": "oif", "-p": "proto", "--sport": "sport",
             "--dport": "dport", "--sports": "sport", "--dports": "dport", "--ctstate": "state",
             "--limit": "limit", "--comment": "comment", "--log-prefix": "prefix", "-j": "action",
             "--to-source": "target", "--to-destination": "target", "--to-ports": "target"}
    tok = shlex.split(text)
    for f, val in zip(tok, tok[1:]):
        if f in flags: v[flags[f]] = val
    a = v.get("action", "")
    if a:
        if a.lower() in ACTIONS: v["action"] = a.lower()
        else: v["action"], v["target"] = "jump", a
    return v, sorted(shlex.split(build(b, v, fam))) == sorted(tok)

# ---------- GUI ----------
def gui():
    import tkinter as tk
    from tkinter import ttk, messagebox, simpledialog
    root = tk.Tk(); root.title("Firewall UI"); root.geometry("1100x640")
    st = dict(rules=[], chains=[], b="", proc=None, sel=None, mode="")
    tools, mgr = detect()

    def call(cmd, **kw):
        p = st["proc"]
        p.stdin.write(json.dumps(dict(kw, cmd=cmd)) + "\n"); p.stdin.flush()
        line = p.stdout.readline()
        if not line: raise RuntimeError("Authorization failed or helper stopped. Restart the app.")
        r = json.loads(line)
        if not r["ok"]: raise RuntimeError(r["res"])
        return r["res"]

    top = ttk.Frame(root, padding=4); top.pack(fill="x")
    status = ttk.Label(root, relief="sunken", padding=4); status.pack(side="bottom", fill="x")
    panes = ttk.PanedWindow(root, orient="horizontal"); panes.pack(fill="both", expand=True)
    left = ttk.Frame(panes); right = ttk.Frame(panes, padding=10, width=380)
    panes.add(left, weight=3); panes.add(right, weight=1)
    tree = ttk.Treeview(left, columns=("n", "rule"), selectmode="browse")
    for c, t, w in (("#0", "Table / chain", 220), ("n", "ID", 45), ("rule", "Rule", 450)):
        tree.heading(c, text=t); tree.column(c, width=w, stretch=c == "rule")
    bar = ttk.Scrollbar(left, command=tree.yview); tree.configure(yscrollcommand=bar.set)
    bar.pack(side="right", fill="y"); tree.pack(fill="both", expand=True)

    def status_text():
        if not st["rules"] and all(c["policy"] in ("", "accept") for c in st["chains"]):
            unit = "nftables" if st["b"] == "nftables" else "iptables"
            on = quiet(["systemctl", "is-enabled", unit]) == "enabled"
            s = "INACTIVE" if on else "DISABLED (nothing filtering, service not enabled)"
        else: s = "ACTIVE"
        conf = next((p for p in ("/etc/nftables.conf", "/etc/sysconfig/nftables.conf") if os.access(p, os.R_OK)), None)
        if st["b"] == "nftables" and conf:
            try: run(["nft", "-c", "-f", conf])
            except RuntimeError as e:
                if "not permitted" not in str(e): s += f" | MISCONFIGURED: check {conf}"
        warn = f" | Managed by {', '.join(mgr)}: it may overwrite your edits" if mgr else ""
        return f"{st['b']}: {s}{warn}"

    def reload():
        clear()
        try: data = call("read", b=st["b"])
        except Exception as e:
            status.config(text=f"ERROR: {e}"); return
        st.update(data); tree.delete(*tree.get_children())
        for i, c in enumerate(st["chains"]):
            note = f"policy: {c['policy']}" if c["policy"] else ""
            tree.insert("", "end", f"c{i}", text=f"{c['fam']} {c['table']} {c['chain']}", open=True,
                        values=("", note + (" (read-only)" if c["ro"] else "")))
            for j, r in enumerate(st["rules"]):
                if all(r[k] == c[k] for k in ("fam", "table", "chain")):
                    tree.insert(f"c{i}", "end", f"r{j}", values=(r["id"], r["text"]))
        status.config(text=status_text())

    def current():
        s = tree.selection()
        if not s: return None, None
        kind, i = s[0][0], int(s[0][1:])
        return kind, st["rules" if kind == "r" else "chains"][i]

    def clear():
        for w in right.winfo_children(): w.destroy()
        for k in ("edit", "del", "up", "down"): btn[k].state(["disabled"])

    def apply(op, item, text="", id=0, extra=""):
        try: call("change", b=st["b"], op=op, fam=item["fam"], table=item["table"], chain=item["chain"],
                  text=text, id=id, extra=extra)
        except Exception as e:
            messagebox.showerror("Not applied", str(e)); return
        win = tk.Toplevel(root); win.title("Keep changes?"); win.transient(root); win.wait_visibility(); win.grab_set()
        label = ttk.Label(win, padding=20); label.pack()
        done = []
        def finish(keep):
            if done: return
            done.append(1); win.destroy()
            try: call("commit" if keep else "rollback")
            except Exception as e: messagebox.showerror("Firewall", str(e))
            reload()
        def tick(n):
            if done: return
            if n <= 0: return finish(False)
            label.config(text=f"Change applied. Reverting in {n}s unless you keep it.")
            root.after(1000, tick, n - 1)
        ttk.Button(win, text="Keep", command=lambda: finish(True)).pack(side="left", expand=True, pady=8)
        ttk.Button(win, text="Revert", command=lambda: finish(False)).pack(side="left", expand=True, pady=8)
        win.protocol("WM_DELETE_WINDOW", lambda: finish(False))
        tick(WAIT - 3)

    def form(new):
        kind, item = current()
        if not item or item["ro"]:
            if new: messagebox.showinfo("Add rule", "Select a writable chain or rule first.")
            return
        for w in right.winfo_children(): w.destroy()
        text = "" if new else item["text"]
        vals, exact = parse(st["b"], text, item["fam"]) if text else ({}, True)
        ttk.Label(right, text=("New rule in " if new else "Edit rule in ") + item["chain"]).grid(columnspan=2, sticky="w")
        vars = {}
        raw = tk.StringVar(value=text)
        for i, (k, label) in enumerate(FIELDS, 1):
            vars[k] = tk.StringVar(value=vals.get(k, "") if exact else "")
            ttk.Label(right, text=label).grid(row=i, column=0, sticky="w")
            opts = {"action": ACTIONS, "proto": ["tcp", "udp", "icmp", "sctp"],
                    "state": ["new", "established,related", "invalid"]}.get(k)
            w = ttk.Combobox(right, textvariable=vars[k], values=opts) if opts else ttk.Entry(right, textvariable=vars[k])
            w.grid(row=i, column=1, sticky="ew", pady=1)
            if not exact: w.state(["disabled"])
            vars[k].trace_add("write", lambda *_: raw.set(build(st["b"], {k: x.get() for k, x in vars.items()}, item["fam"])))
        n = len(FIELDS) + 1
        hint = "Final rule (editable: any native match works)" if exact else "Advanced rule: edit the text directly"
        ttk.Label(right, text=hint).grid(row=n, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Entry(right, textvariable=raw).grid(row=n + 1, columnspan=2, sticky="ew")
        def submit():
            if not raw.get().strip(): return
            if not new: apply("replace", item, raw.get(), item["id"])
            elif kind == "r": apply("insert", item, raw.get(), item["id"])
            else: apply("add", item, raw.get())
        ttk.Button(right, text="Apply", command=submit).grid(row=n + 2, column=1, sticky="e", pady=8)
        right.columnconfigure(1, weight=1)

    def delete():
        kind, item = current()
        if item and not item["ro"] and messagebox.askyesno("Delete", "Delete the selected rule?"):
            apply("delete", item, id=item["id"])

    def move(way):
        kind, item = current()
        other = tree.prev(tree.selection()[0]) if way < 0 else tree.next(tree.selection()[0])
        if other: apply("move", item, item["text"], item["id"], [st["rules"][int(other[1:])]["id"], way])

    def policy():
        kind, c = current()
        if not c or c["ro"] or not c.get("policy"):
            return messagebox.showinfo("Policy", "Select a base chain row.")
        p = simpledialog.askstring("Policy", "Default policy (accept or drop):", initialvalue=c["policy"])
        if p in ("accept", "drop"): apply("policy", c, p)

    def newchain():
        hint = "family table chain [hook] [type]\n" + (
            "e.g. inet filter input input filter" if st["b"] == "nftables" else "e.g. ipv4 filter MYCHAIN")
        p = (simpledialog.askstring("New chain", hint) or "").split()
        if len(p) < 3: return
        extra = ""
        if st["b"] == "nftables" and len(p) > 3:
            if p[3] not in ("input", "output", "forward", "prerouting", "postrouting"): return
            typ = p[4] if len(p) > 4 and p[4] in ("filter", "nat", "route") else "filter"
            extra = f"type {typ} hook {p[3]} priority 0;"
        apply("newchain", dict(fam=p[0], table=p[1], chain=p[2]), extra=extra)

    def delchain():
        kind, c = current()
        if kind == "c" and not c["ro"] and messagebox.askyesno("Delete chain", f"Delete {c['chain']} and its rules?"):
            apply("delchain", c)

    def save():
        if mgr and not messagebox.askyesno("Save", f"{', '.join(mgr)} is active. Save anyway?"): return
        try: messagebox.showinfo("Saved", call("save", b=st["b"]))
        except Exception as e: messagebox.showerror("Save failed", str(e))

    btn = {}
    for key, label, cmd in (("add", "＋ Add", lambda: form(True)), ("edit", "✎ Edit", lambda: form(False)),
            ("del", "✖ Remove", delete), ("up", "▲", lambda: move(-1)), ("down", "▼", lambda: move(1)),
            ("policy", "⛨ Policy", policy), ("chain", "＋ Chain", newchain), ("delchain", "✖ Chain", delchain),
            ("reload", "⟳ Reload", reload), ("save", "💾 Save", save)):
        btn[key] = ttk.Button(top, text=label, command=cmd); btn[key].pack(side="left", padx=2)

    def selected(_):
        clear()
        kind, item = current()
        if kind == "r" and not item["ro"]:
            for k in ("edit", "del", "up", "down"): btn[k].state(["!disabled"])
            form(False)
    tree.bind("<<TreeviewSelect>>", selected)

    def start():
        if not tools: return status.config(text="ERROR: neither nftables nor iptables is installed.")
        st["b"] = "nftables" if tools[0] == "nft" else tools[0]
        if len(tools) == 2 and not quiet(["iptables", "-V"]).count("nf_tables"):
            if messagebox.askyesno("Backend", "Legacy iptables found. Manage iptables (Yes) or nftables (No)?"):
                st["b"] = "iptables"
        elif len(tools) == 2 and mgr and "ufw" in mgr: st["b"] = "iptables"
        cmd = [sys.executable, "-I", os.path.abspath(__file__), "--helper"]
        if os.geteuid():
            if not shutil.which("pkexec"):
                return status.config(text="ERROR: pkexec not found. Run with: sudo firewallui")
            cmd = ["pkexec"] + cmd
        status.config(text="Waiting for authorization…"); root.update()
        st["proc"] = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        reload()

    clear(); root.after(100, start); root.mainloop()

if __name__ == "__main__":
    Helper().serve() if "--helper" in sys.argv else gui()

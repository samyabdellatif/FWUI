"""Shared rendering and transaction behavior for the desktop window."""
import os
import json
import tkinter as tk
from tkinter import messagebox, ttk

from . import ui_actions
from .rules import describe, hook_of
from .system import quiet, run
from .constants import WAIT

# Read helper state and render Simple or Advanced mode
class UIState:
    def call(self, command, **values):
        process = self.st["proc"]
        if not process: raise RuntimeError("The firewall helper is not ready yet.")
        process.stdin.write(json.dumps(dict(values, cmd=command)) + "\n")
        process.stdin.flush()
        line = process.stdout.readline()
        if not line: raise RuntimeError("Authorization failed or helper stopped. Restart the app.")
        result = json.loads(line)
        if not result["ok"]: raise RuntimeError(result["res"])
        return result["res"]

    def status_text(self):
        if not self.st["rules"] and all(c["policy"] in ("", "accept") for c in self.st["chains"]):
            unit = "nftables" if self.st["b"] == "nftables" else "iptables"
            state = "INACTIVE" if quiet(["systemctl", "is-enabled", unit]) == "enabled" else \
                "DISABLED (nothing filtering, service not enabled)"
        else: state = "ACTIVE"
        config = next((path for path in ("/etc/nftables.conf", "/etc/sysconfig/nftables.conf")
                       if os.access(path, os.R_OK)), None)
        if self.st["b"] == "nftables" and config:
            try: run(["nft", "-c", "-f", config])
            except RuntimeError as error:
                if "not permitted" not in str(error): state += f" | MISCONFIGURED: check {config}"
        warning = f" | Managed by {', '.join(self.mgr)}: it may overwrite your edits" if self.mgr else ""
        return f"{self.st['b']}: {state}{warning}"

    def reload(self):
        self.clear()
        try: data = self.call("read", b=self.st["b"])
        except Exception as error:
            self.status.config(text=f"ERROR: {error}"); return
        self.st.update(data); self.tree.delete(*self.tree.get_children())
        advanced = self.st["adv"].get()
        self.tree.configure(displaycolumns=("n", "rule") if advanced else ("rule",))
        self.tree.heading("#0", text="Table / chain" if advanced else "Direction")
        self.st["simple_rows"] = {}
        for index, chain in enumerate(self.st["chains"]):
            hook = hook_of(chain)
            if not advanced and hook not in ("input", "output"): continue
            note = f"policy: {chain['policy']}" if chain["policy"] else ""
            if advanced: title = f"{chain['fam']} {chain['table']} {chain['chain']}"
            else:
                family = {"inet": "IPv4 + IPv6", "ip": "IPv4", "ipv4": "IPv4",
                          "ip6": "IPv6", "ipv6": "IPv6"}.get(chain["fam"], chain["fam"])
                title = f"{'Incoming' if hook == 'input' else 'Outgoing'} ({family})"
                if chain["policy"]:
                    note = "Blocked by default" if chain["policy"] == "drop" else "Allowed by default"
            if chain["ro"]: note = (note + " | " if note else "") + "read-only (managed elsewhere)"
            self.tree.insert("", "end", f"c{index}", text=title, open=True, values=("", note))
            for rule_index, rule in enumerate(self.st["rules"]):
                if not all(rule[key] == chain[key] for key in ("fam", "table", "chain")): continue
                if advanced: shown = rule["text"]
                else:
                    plain, system = describe(self.st["b"], rule, hook)
                    if system: continue
                    shown = plain or "Advanced rule (open Advanced mode to inspect)"
                    self.st["simple_rows"][rule_index] = dict(description=plain, system=system)
                self.tree.insert(f"c{index}", "end", f"r{rule_index}", values=(rule["id"], shown))
        self.status.config(text=self.status_text())

    # Selection and contextual controls
    def current(self):
        selection = self.tree.selection()
        if not selection: return None, None
        kind, index = selection[0][0], int(selection[0][1:])
        return kind, self.st["rules" if kind == "r" else "chains"][index]

    def clear(self):
        for widget in self.right.winfo_children(): widget.destroy()
        for key in ("edit", "del", "up", "down"): self.btn[key].state(["disabled"])
        if not self.st["adv"].get():
            ttk.Label(self.right, text="Simple mode", font=("TkDefaultFont", 12, "bold")).pack(anchor="w")
            ttk.Label(self.right, text="Use Add rule to create an incoming or outgoing rule in plain language. Use Websites to block exact website names. Keep confirms temporary firewall changes; Save stores firewall rules for startup. Switch to Advanced mode for raw rules.",
                      wraplength=340).pack(anchor="w", pady=8)

    def selected(self, _event):
        self.clear()
        kind, item = self.current()
        if kind != "r": return
        if self.st["adv"].get():
            if not item["ro"]:
                for key in ("edit", "del", "up", "down"): self.btn[key].state(["!disabled"])
                ui_actions.form(self, False)
            return
        index = int(self.tree.selection()[0][1:])
        info = self.st["simple_rows"].get(index, {})
        ttk.Label(self.right, text=info.get("description") or "This rule needs Advanced mode to interpret.",
                  wraplength=340).pack(anchor="w")
        if not item["ro"] and info.get("description"): self.btn["del"].state(["!disabled"])

    # Keep-or-revert dialog and user actions
    def confirm_pending(self, on_finished=None):
        window = tk.Toplevel(self.root); window.title("Keep changes?"); window.transient(self.root)
        window.wait_visibility(); window.grab_set()
        label = ttk.Label(window, padding=20); label.pack()
        done = []
        def finish(keep):
            if done: return
            done.append(1); window.destroy()
            try: self.call("commit" if keep else "rollback")
            except Exception as error: messagebox.showerror("Firewall", str(error))
            self.reload()
            if on_finished: on_finished()
        def tick(seconds):
            if done: return
            if seconds <= 0: return finish(False)
            label.config(text=f"Change applied. Reverting in {seconds}s unless you keep it.")
            self.root.after(1000, tick, seconds - 1)
        ttk.Button(window, text="Keep", command=lambda: finish(True)).pack(side="left", expand=True, pady=8)
        ttk.Button(window, text="Revert", command=lambda: finish(False)).pack(side="left", expand=True, pady=8)
        window.protocol("WM_DELETE_WINDOW", lambda: finish(False))
        tick(WAIT - 3)

    def apply(self, op, item, text="", id=0, extra=""):
        try:
            self.call("change", b=self.st["b"], op=op, fam=item["fam"], table=item["table"],
                      chain=item["chain"], text=text, id=id, extra=extra)
        except Exception as error:
            messagebox.showerror("Not applied", str(error)); return
        self.confirm_pending()

    def apply_many(self, changes):
        try: self.call("change_many", b=self.st["b"], changes=changes)
        except Exception as error:
            messagebox.showerror("Not applied", str(error)); return
        self.confirm_pending()

    def switch_mode(self):
        visible = set(self.btn) if self.st["adv"].get() else {"add", "web", "reload", "save"}
        for key, button in self.btn.items():
            button.pack_forget()
            if key in visible: button.pack(side="left", padx=2)
        if self.st["proc"]: self.reload()

"""Tk window layout and lifecycle for Firewall UI."""
import os
import shutil
import subprocess
import sys
import tkinter as tk
from tkinter import messagebox, ttk

from . import ui_actions
from .system import detect
from .ui_state import UIState
from .websites import open_manager
from .wizard import open_wizard

# Construct widgets and connect them to UI actions
class FirewallUI(UIState):
    def __init__(self, entry_path):
        self.root = tk.Tk()
        self.root.title("Firewall UI")
        self.root.geometry("1100x640")
        self.entry_path = os.path.abspath(entry_path)
        self.st = dict(rules=[], chains=[], b="", proc=None, simple_rows={})
        self.st["adv"] = tk.BooleanVar(value=False)
        self.tools, self.mgr = detect()
        self._build_widgets()
        self._build_toolbar()
        self.clear()
        self.root.after(100, self.start)

    def _build_widgets(self):
        self.top = ttk.Frame(self.root, padding=4); self.top.pack(fill="x")
        self.status = ttk.Label(self.root, relief="sunken", padding=4)
        self.status.pack(side="bottom", fill="x")
        panes = ttk.PanedWindow(self.root, orient="horizontal"); panes.pack(fill="both", expand=True)
        left = ttk.Frame(panes)
        self.right = ttk.Frame(panes, padding=10, width=380)
        panes.add(left, weight=3); panes.add(self.right, weight=1)
        self.tree = ttk.Treeview(left, columns=("n", "rule"), selectmode="browse")
        for column, title, width in (("#0", "Table / chain", 220), ("n", "ID", 45), ("rule", "Rule", 450)):
            self.tree.heading(column, text=title)
            self.tree.column(column, width=width, stretch=column == "rule")
        scrollbar = ttk.Scrollbar(left, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.selected)

    def _build_toolbar(self):
        callbacks = (
            ("add", "Add rule", lambda: ui_actions.form(self, True) if self.st["adv"].get() else open_wizard(self)),
            ("edit", "Edit", lambda: ui_actions.form(self, False)),
            ("del", "Remove", lambda: ui_actions.delete(self)),
            ("up", "Move up", lambda: ui_actions.move(self, -1)),
            ("down", "Move down", lambda: ui_actions.move(self, 1)),
            ("policy", "Policy", lambda: ui_actions.policy(self)),
            ("chain", "Add chain", lambda: ui_actions.newchain(self)),
            ("delchain", "Remove chain", lambda: ui_actions.delete_chain(self)),
            ("web", "Websites", lambda: open_manager(self)),
            ("reload", "Reload", self.reload),
            ("save", "Save", lambda: ui_actions.save(self)),
        )
        self.btn = {}
        for key, label, callback in callbacks:
            self.btn[key] = ttk.Button(self.top, text=label, command=callback)
            self.btn[key].pack(side="left", padx=2)
        ttk.Checkbutton(self.top, text="Advanced mode", variable=self.st["adv"],
                        command=self.switch_mode).pack(side="right")
        self.switch_mode()

    # Start the privileged helper and load the selected backend
    def start(self):
        if not self.tools:
            return self.status.config(text="ERROR: neither nftables nor iptables is installed.")
        self.st["b"] = "nftables" if self.tools[0] == "nft" else self.tools[0]
        if len(self.tools) == 2 and not self._iptables_uses_nft():
            if messagebox.askyesno("Backend", "Legacy iptables found. Manage iptables (Yes) or nftables (No)?"):
                self.st["b"] = "iptables"
        elif len(self.tools) == 2 and self.mgr and "ufw" in self.mgr:
            self.st["b"] = "iptables"
        command = [sys.executable, "-I", self.entry_path, "--helper"]
        if os.geteuid():
            if not shutil.which("pkexec"):
                return self.status.config(text="ERROR: pkexec not found. Run with: sudo firewallui")
            command = ["pkexec"] + command
        self.status.config(text="Waiting for authorization…")
        self.root.update()
        self.st["proc"] = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.reload()

    def _iptables_uses_nft(self):
        from .system import quiet
        return "nf_tables" in quiet(["iptables", "-V"])

    def run(self):
        self.root.mainloop()

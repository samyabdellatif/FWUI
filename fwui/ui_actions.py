"""Callbacks for the Advanced rule editor and chain controls."""
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

from .constants import ACTIONS, FIELDS
from .rules import build, parse

# Render the structured/native rule editor
def form(ui, new):
    kind, item = ui.current()
    if not item or item["ro"]:
        if new: messagebox.showinfo("Add rule", "Select a writable chain or rule first.")
        return
    for widget in ui.right.winfo_children(): widget.destroy()
    text = "" if new else item["text"]
    values, exact = parse(ui.st["b"], text, item["fam"]) if text else ({}, True)
    ttk.Label(ui.right, text=("New rule in " if new else "Edit rule in ") + item["chain"]).grid(
        columnspan=2, sticky="w")
    variables = {}
    raw = tk.StringVar(value=text)
    for row, (key, label) in enumerate(FIELDS, 1):
        variables[key] = tk.StringVar(value=values.get(key, "") if exact else "")
        ttk.Label(ui.right, text=label).grid(row=row, column=0, sticky="w")
        options = {"action": ACTIONS, "proto": ["tcp", "udp", "icmp", "sctp"],
                   "state": ["new", "established,related", "invalid"]}.get(key)
        widget = ttk.Combobox(ui.right, textvariable=variables[key], values=options) if options else \
            ttk.Entry(ui.right, textvariable=variables[key])
        widget.grid(row=row, column=1, sticky="ew", pady=1)
        if not exact: widget.state(["disabled"])
        variables[key].trace_add("write", lambda *_: raw.set(
            build(ui.st["b"], {key: value.get() for key, value in variables.items()}, item["fam"])))
    row = len(FIELDS) + 1
    hint = "Final rule (editable: any native match works)" if exact else "Advanced rule: edit the text directly"
    ttk.Label(ui.right, text=hint).grid(row=row, columnspan=2, sticky="w", pady=(8, 0))
    ttk.Entry(ui.right, textvariable=raw).grid(row=row + 1, columnspan=2, sticky="ew")

    def submit():
        if not raw.get().strip(): return
        if not new: ui.apply("replace", item, raw.get(), item["id"])
        elif kind == "r": ui.apply("insert", item, raw.get(), item["id"])
        else: ui.apply("add", item, raw.get())
    ttk.Button(ui.right, text="Apply", command=submit).grid(row=row + 2, column=1, sticky="e", pady=8)
    ui.right.columnconfigure(1, weight=1)

# Mutate selected rules and chains
def delete(ui):
    kind, item = ui.current()
    if not ui.st["adv"].get():
        selected = ui.tree.selection()
        info = ui.st["simple_rows"].get(int(selected[0][1:])) if selected else None
        if not info or not info["description"]:
            return messagebox.showinfo("Advanced rule", "Switch to Advanced mode to remove this rule safely.")
    if item and not item["ro"] and messagebox.askyesno("Remove rule", "Remove the selected rule?"):
        ui.apply("delete", item, id=item["id"])

def move(ui, way):
    _, item = ui.current()
    selected = ui.tree.selection()
    if not selected: return
    other = ui.tree.prev(selected[0]) if way < 0 else ui.tree.next(selected[0])
    if other:
        ui.apply("move", item, item["text"], item["id"],
                 [ui.st["rules"][int(other[1:])]["id"], way])

def policy(ui):
    _, chain = ui.current()
    if not chain or chain["ro"] or not chain.get("policy"):
        return messagebox.showinfo("Policy", "Select a base chain row.")
    value = simpledialog.askstring("Policy", "Default policy (accept or drop):", initialvalue=chain["policy"])
    if value in ("accept", "drop"): ui.apply("policy", chain, value)

def newchain(ui):
    hint = "family table chain [hook] [type]\n" + (
        "e.g. inet filter input input filter" if ui.st["b"] == "nftables" else "e.g. ipv4 filter MYCHAIN")
    parts = (simpledialog.askstring("New chain", hint) or "").split()
    if len(parts) < 3: return
    extra = ""
    if ui.st["b"] == "nftables" and len(parts) > 3:
        if parts[3] not in ("input", "output", "forward", "prerouting", "postrouting"): return
        chain_type = parts[4] if len(parts) > 4 and parts[4] in ("filter", "nat", "route") else "filter"
        extra = f"type {chain_type} hook {parts[3]} priority 0;"
    ui.apply("newchain", dict(fam=parts[0], table=parts[1], chain=parts[2]), extra=extra)

def delete_chain(ui):
    kind, chain = ui.current()
    if kind == "c" and not chain["ro"] and messagebox.askyesno(
            "Delete chain", f"Delete {chain['chain']} and its rules?"):
        ui.apply("delchain", chain)

def save(ui):
    if ui.mgr and not messagebox.askyesno("Save", f"{', '.join(ui.mgr)} is active. Save anyway?"): return
    try: messagebox.showinfo("Saved", ui.call("save", b=ui.st["b"]))
    except Exception as error: messagebox.showerror("Save failed", str(error))

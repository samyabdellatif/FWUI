"""Simple-mode controls for tagged /etc/hosts website blocks."""
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

# Apply a website block using the same confirmation timer as firewall rules
def block_websites(ui, raw, on_finished=None, parent=None):
    try: result = ui.call("hosts", action="block", domains=raw)
    except Exception as error:
        messagebox.showerror("Could not block website", str(error), parent=parent); return
    if not result["changed"]:
        messagebox.showinfo("Website already blocked", "These website names are already blocked.", parent=parent)
        if on_finished: on_finished()
        return
    ui.confirm_pending(on_finished)

# List and remove only entries managed by FWUI
def open_manager(ui):
    window = tk.Toplevel(ui.root); window.title("Blocked websites"); window.transient(ui.root)
    ttk.Label(window, text="Website blocks apply device-wide and match exact host names in /etc/hosts. Subdomains, alternate service names, cached connections, VPNs, or encrypted DNS may bypass them.",
              wraplength=440, padding=10).pack(fill="x")
    frame = ttk.Frame(window); frame.pack(fill="both", expand=True, padx=10, pady=4)
    listing = ttk.Treeview(frame, columns=("domain",), show="headings", height=8)
    listing.heading("domain", text="Blocked website name")
    listing.column("domain", width=400)
    scrollbar = ttk.Scrollbar(frame, command=listing.yview)
    listing.configure(yscrollcommand=scrollbar.set)
    scrollbar.pack(side="right", fill="y")
    listing.pack(fill="both", expand=True)
    controls = ttk.Frame(window, padding=8); controls.pack(fill="x")

    def refresh():
        listing.delete(*listing.get_children())
        try: domains = ui.call("hosts", action="list")
        except Exception as error:
            messagebox.showerror("Could not read website blocks", str(error), parent=window); return
        for domain in domains: listing.insert("", "end", values=(domain,))

    def add():
        raw = simpledialog.askstring("Block website", "Enter host name(s), comma-separated.\nExample: youtube.com, www.youtube.com",
                                     parent=window)
        if raw: block_websites(ui, raw, refresh, window)

    def remove():
        selected = listing.selection()
        if not selected: return
        domain = listing.item(selected[0], "values")[0]
        if not messagebox.askyesno("Unblock website", f"Remove FWUI's block for {domain}?", parent=window): return
        try: result = ui.call("hosts", action="unblock", domains=domain)
        except Exception as error:
            messagebox.showerror("Could not unblock website", str(error), parent=window); return
        if result["changed"]: ui.confirm_pending(refresh)
        else: refresh()

    ttk.Button(controls, text="Block website", command=add).pack(side="left")
    ttk.Button(controls, text="Unblock selected", command=remove).pack(side="left", padx=6)
    ttk.Button(controls, text="Close", command=window.destroy).pack(side="right")
    refresh()

"""Step-by-step Simple-mode rule and website wizard."""
import tkinter as tk
from tkinter import ttk

from .constants import SERVICES
from .planner import plan_connection
from .rules import normalize_domains
from .websites import block_websites

# Ask approachable questions before displaying a confirmation summary
def open_wizard(ui):
    window = tk.Toplevel(ui.root); window.title("Add rule"); window.transient(ui.root)
    kind = tk.StringVar(value="connection")
    action = tk.StringVar(value="Block")
    direction = tk.StringVar(value="Incoming")
    service = tk.StringVar(value="Web (HTTP and HTTPS)")
    proto = tk.StringVar(value="tcp")
    ports = tk.StringVar()
    address = tk.StringVar()
    domains = tk.StringVar()
    body = ttk.Frame(window, padding=16); body.pack(fill="both", expand=True)
    navigation = ttk.Frame(window, padding=8); navigation.pack(fill="x")

    def radios(variable, options):
        for label, value in options:
            ttk.Radiobutton(body, text=label, variable=variable, value=value).pack(anchor="w")

    def finish_websites(names):
        window.destroy()
        block_websites(ui, ", ".join(names))

    def finish_rules(changes):
        window.destroy()
        ui.apply_many(changes)

    def show(page):
        for child in body.winfo_children() + navigation.winfo_children(): child.destroy()
        website = kind.get() == "website"
        if page == 0:
            ttk.Label(body, text="What do you want to control?",
                      font=("TkDefaultFont", 12, "bold")).pack(anchor="w", pady=(0, 8))
            radios(kind, (("A network connection", "connection"), ("A website name", "website")))
        elif website and page == 1:
            ttk.Label(body, text="Which website name(s) should be blocked?",
                      font=("TkDefaultFont", 12, "bold")).pack(anchor="w")
            ttk.Entry(body, textvariable=domains, width=42).pack(anchor="w", pady=8)
            ttk.Label(body, text="Enter host names, not URLs. Add names such as youtube.com and www.youtube.com separately.",
                      wraplength=430).pack(anchor="w")
            ttk.Label(body, text="This applies device-wide. Only exact names are blocked; subdomains and encrypted DNS may bypass this.",
                      wraplength=430).pack(anchor="w", pady=(8, 0))
        elif not website and page == 1:
            ttk.Label(body, text="Should traffic be allowed or blocked?",
                      font=("TkDefaultFont", 12, "bold")).pack(anchor="w")
            radios(action, (("Block", "Block"), ("Allow", "Allow")))
            ttk.Label(body, text="Which direction?", font=("TkDefaultFont", 12, "bold")).pack(anchor="w", pady=(12, 0))
            radios(direction, (("Other devices connecting to this computer (incoming)", "Incoming"),
                               ("This computer connecting out (outgoing)", "Outgoing")))
        elif not website and page == 2:
            ttk.Label(body, text="What traffic does this apply to?",
                      font=("TkDefaultFont", 12, "bold")).pack(anchor="w")
            ttk.Label(body, text="Choose a common service, or use Custom port. All traffic means any port and protocol.").pack(anchor="w", pady=4)
            service_box = ttk.Combobox(body, textvariable=service, values=tuple(SERVICES), state="readonly", width=32)
            service_box.pack(anchor="w", pady=4)
            custom = ttk.Frame(body)
            ttk.Label(custom, text="Protocol").grid(row=0, column=0, sticky="w")
            ttk.Combobox(custom, textvariable=proto, values=("tcp", "udp", "Both (TCP and UDP)"),
                         state="readonly", width=20).grid(row=0, column=1, sticky="w")
            ttk.Label(custom, text="Port(s), e.g. 8080 or 8000-8010").grid(row=1, column=0, sticky="w", pady=(6, 0))
            ttk.Entry(custom, textvariable=ports, width=24).grid(row=1, column=1, sticky="w", pady=(6, 0))
            address_label = ttk.Label(body, text="Optional: limit this rule to an IP address or network. Leave empty for any address.")
            address_entry = ttk.Entry(body, textvariable=address, width=38)
            address_label.pack(anchor="w", pady=(10, 4))
            address_entry.pack(anchor="w")
            def show_custom(*_):
                if service.get() == "Custom port": custom.pack(anchor="w", pady=8, before=address_label)
                else: custom.pack_forget()
            service_box.bind("<<ComboboxSelected>>", show_custom)
            show_custom()
        elif website:
            ttk.Label(body, text="Review website block", font=("TkDefaultFont", 12, "bold")).pack(anchor="w")
            try: names = normalize_domains(domains.get())
            except ValueError as error:
                ttk.Label(body, text=str(error), foreground="red", wraplength=430).pack(anchor="w", pady=8)
            else:
                ttk.Label(body, text="Block " + ", ".join(names), wraplength=430).pack(anchor="w", pady=8)
                ttk.Label(body, text="FWUI adds tagged entries to /etc/hosts for IPv4 and IPv6. This is not a complete firewall filter; subdomains, other site services, cached connections, VPNs, or encrypted DNS can bypass it.",
                          wraplength=430).pack(anchor="w")
                ttk.Button(navigation, text="Block website",
                           command=lambda: finish_websites(names)).pack(side="right")
        else:
            ttk.Label(body, text="Review your rule", font=("TkDefaultFont", 12, "bold")).pack(anchor="w")
            try:
                plan = plan_connection(ui.st["b"], ui.st["chains"], ui.st["rules"], action.get(),
                                       direction.get(), service.get(), proto.get(), ports.get(), address.get())
            except ValueError as error:
                ttk.Label(body, text=str(error), foreground="red", wraplength=430).pack(anchor="w", pady=8)
            else:
                changes, summary, technical, warning = plan
                ttk.Label(body, text=summary, wraplength=430).pack(anchor="w", pady=8)
                if warning:
                    ttk.Label(body, text=warning, foreground="#9a4f00", wraplength=430).pack(anchor="w", pady=8)
                details = ttk.Frame(body)
                def toggle_details():
                    if details.winfo_manager():
                        details.pack_forget(); details_button.config(text="Show technical details")
                    else:
                        for child in details.winfo_children(): child.destroy()
                        for line in technical:
                            ttk.Label(details, text=line, wraplength=430).pack(anchor="w", pady=2)
                        details.pack(anchor="w", fill="x", pady=6)
                        details_button.config(text="Hide technical details")
                details_button = ttk.Button(body, text="Show technical details", command=toggle_details)
                details_button.pack(anchor="w")
                ttk.Button(navigation, text="Create rule", command=lambda: finish_rules(changes)).pack(side="right")
        if page: ttk.Button(navigation, text="Back", command=lambda: show(page - 1)).pack(side="left")
        if page == 0 or (website and page == 1) or (not website and page < 3):
            ttk.Button(navigation, text="Next", command=lambda: show(page + 1)).pack(side="right")
        ttk.Button(navigation, text="Cancel", command=window.destroy).pack(side="right", padx=6)

    show(0)
    window.wait_visibility(); window.grab_set()

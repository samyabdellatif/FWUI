"""Apply, snapshot, and persist firewall changes."""
import os
import re
import shlex
import shutil

from .constants import FAM
from .system import read_nft, run

# Firewall transaction operations
class Firewall:
    def __init__(self, transactions):
        self.transactions = transactions

    def snapshot(self, backend, family, table):
        if backend == "iptables":
            saved = run([FAM[family] + "-save", "-t", table])
            return lambda: run([FAM[family] + "-restore"], saved)
        try: saved = run(["nft", "list", "table", family, table])
        except RuntimeError: saved = ""
        script = f"add table {family} {table}\ndelete table {family} {table}\n{saved}"
        return lambda: run(["nft", "-f", "-"], script)

    def _apply_one(self, backend, op, fam, table, chain, text="", id=0, extra=""):
        for name in (fam, table, chain):
            if not re.fullmatch(r"[A-Za-z0-9_][\w.-]*", name): raise RuntimeError("Invalid name: " + name)
        if "\n" in text or (backend == "nftables" and ";" in text):
            raise RuntimeError("One rule only (no ';').")
        if backend == "nftables":
            target = f"{fam} {table} {chain}"
            script = {"add": f"add rule {target} {text}",
                      "insert": f"insert rule {target}" + (f" position {id}" if id else "") + f" {text}",
                      "replace": f"replace rule {target} handle {id} {text}",
                      "delete": f"delete rule {target} handle {id}",
                      "policy": f"chain {target} {{ policy {text}; }}",
                      "newchain": f"add table {fam} {table}\nadd chain {target}" +
                                  (f" {{ {extra} policy accept; }}" if extra else ""),
                      "delchain": f"flush chain {target}\ndelete chain {target}"}.get(op)
            if op == "move":
                other, way = extra
                verb = "insert" if way < 0 else "add"
                script = f"delete rule {target} handle {id}\n{verb} rule {target} position {other} {text}"
            if script is None: raise RuntimeError("Unknown firewall operation.")
            run(["nft", "-f", "-"], script + "\n")
            return
        base, spec = [FAM[fam], "-w", "-t", table], shlex.split(text)
        if op == "add": run(base + ["-A", chain] + spec)
        elif op == "insert": run(base + ["-I", chain] + ([str(id)] if id else []) + spec)
        elif op == "replace": run(base + ["-R", chain, str(id)] + spec)
        elif op == "delete": run(base + ["-D", chain, str(id)])
        elif op == "policy": run(base + ["-P", chain, text.upper()])
        elif op == "newchain": run(base + ["-N", chain])
        elif op == "delchain": run(base + ["-F", chain]); run(base + ["-X", chain])
        elif op == "move":
            run(base + ["-D", chain, str(id)])
            run(base + ["-I", chain, str(id + extra[1])] + spec)
        else: raise RuntimeError("Unknown firewall operation.")

    def change(self, backend, op, fam, table, chain, text="", id=0, extra=""):
        if self.transactions.pending: raise RuntimeError("Confirm or revert the previous change first.")
        undo = self.snapshot(backend, fam, table)
        try: self._apply_one(backend, op, fam, table, chain, text, id, extra)
        except Exception as error:
            try: undo()
            except Exception as rollback_error:
                raise RuntimeError(f"{error}; rollback failed: {rollback_error}") from error
            raise
        self.transactions.stage(undo)

    def change_many(self, backend, changes):
        if self.transactions.pending: raise RuntimeError("Confirm or revert the previous change first.")
        if not changes: raise RuntimeError("No firewall rules to apply.")
        undos, seen = [], set()
        try:
            for change in changes:
                key = (change["fam"], change["table"])
                if key not in seen:
                    undos.append(self.snapshot(backend, *key)); seen.add(key)
                self._apply_one(backend, **change)
        except Exception as error:
            failures = []
            for undo in reversed(undos):
                try: undo()
                except Exception as rollback_error: failures.append(str(rollback_error))
            if failures: raise RuntimeError(f"{error}; rollback failed: {'; '.join(failures)}") from error
            raise

        def undo_all():
            failures = []
            for undo in reversed(undos):
                try: undo()
                except Exception as error: failures.append(str(error))
            if failures: raise RuntimeError("Rollback failed: " + "; ".join(failures))
        self.transactions.stage(undo_all)

    # Persist current firewall tables using the platform's existing paths
    def save(self, backend):
        if backend == "nftables":
            path = "/etc/sysconfig/nftables.conf" if os.path.isdir("/etc/sysconfig") else "/etc/nftables.conf"
            chains, _ = read_nft()
            output = {path: "#!/usr/sbin/nft -f\n"}
            for family, table in sorted({(c["fam"], c["table"]) for c in chains if not c["ro"]}):
                output[path] += f"add table {family} {table}\ndelete table {family} {table}\n"
                output[path] += run(["nft", "list", "table", family, table])
        else:
            if os.path.isdir("/etc/sysconfig"):
                paths = ["/etc/sysconfig/iptables", "/etc/sysconfig/ip6tables"]
            elif os.path.isdir("/etc/iptables") and os.path.exists("/etc/arch-release"):
                paths = ["/etc/iptables/iptables.rules", "/etc/iptables/ip6tables.rules"]
            else: paths = ["/etc/iptables/rules.v4", "/etc/iptables/rules.v6"]
            output = {path: run([command + "-save"]) for path, command in zip(paths, FAM.values())
                      if shutil.which(command)}
        for path, data in output.items():
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if os.path.exists(path): shutil.copy2(path, path + ".bak")
            with open(path, "w") as saved: saved.write(data)
        return "Saved to " + ", ".join(output)

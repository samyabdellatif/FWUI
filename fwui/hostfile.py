"""Manage FWUI-owned website entries in /etc/hosts."""
import ipaddress
import os
import re
import shutil
import stat
import tempfile

from .constants import HOSTS_FILE
from .rules import normalize_domains

# Read, atomically write, and identify only tagged FWUI entries
class WebsiteBlocks:
    def __init__(self, transactions):
        self.transactions = transactions

    @staticmethod
    def _owner(line):
        _, marker, comment = line.partition("#")
        match = re.fullmatch(r"\s*firewallui-block\s+([a-z0-9.-]+)\s*", comment) if marker else None
        return match[1] if match else ""

    @staticmethod
    def _host_names(line):
        fields = line.partition("#")[0].split()
        if len(fields) < 2: return []
        try: ipaddress.ip_address(fields[0])
        except ValueError: return []
        return [name.rstrip(".").lower() for name in fields[1:]]

    @staticmethod
    def _read():
        with open(HOSTS_FILE, encoding="utf-8", errors="surrogateescape") as hosts:
            return hosts.readlines()

    @staticmethod
    def _write(lines):
        path = os.path.realpath(HOSTS_FILE)
        original = os.stat(path)
        fd, temp = tempfile.mkstemp(prefix=".firewallui-hosts-", dir=os.path.dirname(path))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as hosts:
                hosts.writelines(lines)
                hosts.flush()
                os.fsync(hosts.fileno())
            shutil.copystat(path, temp, follow_symlinks=True)
            os.chown(temp, original.st_uid, original.st_gid)
            os.chmod(temp, stat.S_IMODE(original.st_mode))
            os.utime(temp, None)
            os.replace(temp, path)
        finally:
            if os.path.exists(temp): os.unlink(temp)

    # Undo helpers preserve unrelated edits made while a confirmation is pending
    def _remove(self, rows):
        lines = self._read()
        remaining = list(lines)
        for row in rows:
            if row in remaining: remaining.remove(row)
        self._write(remaining)

    def _restore(self, rows):
        lines = self._read()
        available, missing = list(lines), []
        for row in rows:
            if row in available: available.remove(row)
            else: missing.append(row)
        if not missing: return
        if lines and not lines[-1].endswith(("\n", "\r")): lines[-1] += "\n"
        self._write(lines + missing)

    # List, block, or unblock host names under a shared rollback timer
    def handle(self, action, domains=""):
        lines = self._read()
        if action == "list":
            owners = {self._owner(line) for line in lines}
            return sorted(owner for owner in owners if owner)
        if action not in ("block", "unblock"): raise RuntimeError("Unknown website action.")
        if self.transactions.pending: raise RuntimeError("Confirm or revert the previous change first.")
        requested = normalize_domains(domains)
        if action == "unblock":
            removed = [line for line in lines if self._owner(line) in requested]
            if not removed: return {"changed": False, "domains": requested}
            self._write([line for line in lines if line not in removed])
            self.transactions.stage(lambda: self._restore(removed))
            return {"changed": True, "domains": requested}

        owned = {self._owner(line) for line in lines if self._owner(line)}
        conflicts = sorted({name for line in lines if self._owner(line) not in requested
                            for name in self._host_names(line) if name in requested})
        if conflicts:
            raise RuntimeError("These names already have unmanaged entries in /etc/hosts: " +
                               ", ".join(conflicts))
        rows = [f"{address} {domain} # firewallui-block {domain}\n"
                for domain in requested for address in ("0.0.0.0", "::")
                if domain not in owned or not any(
                    self._owner(line) == domain and line.startswith(address + " ")
                    for line in lines)]
        if not rows: return {"changed": False, "domains": requested}
        updated = list(lines)
        if updated and not updated[-1].endswith(("\n", "\r")): updated[-1] += "\n"
        self._write(updated + rows)
        self.transactions.stage(lambda: self._remove(rows))
        return {"changed": True, "domains": requested}

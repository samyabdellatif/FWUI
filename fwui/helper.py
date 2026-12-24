"""Privileged JSON-line service used by the desktop UI."""
import json
import sys

from .firewall import Firewall
from .hostfile import WebsiteBlocks
from .system import read_ipt, read_nft
from .transactions import Transactions

# Dispatch one UI request at a time through the authorized helper
class Helper:
    def __init__(self):
        self.transactions = Transactions()
        self.firewall = Firewall(self.transactions)
        self.websites = WebsiteBlocks(self.transactions)

    def dispatch(self, request):
        command = request.pop("cmd")
        if command == "read":
            chains, rules = read_nft() if request["b"] == "nftables" else read_ipt()
            return dict(chains=chains, rules=rules)
        if command == "change":
            return self.firewall.change(backend=request.pop("b"), **request)
        if command == "change_many":
            return self.firewall.change_many(backend=request.pop("b"), **request)
        if command == "hosts": return self.websites.handle(**request)
        if command == "save": return self.firewall.save(backend=request.pop("b"))
        if command == "commit": return self.transactions.commit()
        if command == "rollback": return self.transactions.rollback()
        raise RuntimeError("Unknown command.")

    # Keep the helper alive until the UI closes, then revert any pending change
    def serve(self):
        for line in sys.stdin:
            try:
                reply = dict(ok=True, res=self.dispatch(json.loads(line)))
            except Exception as error:
                reply = dict(ok=False, res=str(error))
            print(json.dumps(reply), flush=True)
        self.transactions.rollback()

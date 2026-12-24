"""Shared keep-or-revert timer for firewall and website changes."""
import threading

from .constants import WAIT

# Track one unconfirmed change at a time
class Transactions:
    def __init__(self):
        self.undo = None
        self.timer = None
        self.lock = threading.Lock()

    @property
    def pending(self):
        return self.undo is not None

    # Arm automatic rollback, or finish the user's Keep/Revert decision
    def stage(self, undo):
        if self.pending: raise RuntimeError("Confirm or revert the previous change first.")
        self.undo = undo
        self.timer = threading.Timer(WAIT, self.rollback)
        self.timer.daemon = True
        self.timer.start()

    def rollback(self):
        with self.lock:
            if not self.undo: return
            undo = self.undo
            if self.timer: self.timer.cancel()
            self.timer = None
            undo()
            self.undo = None

    def commit(self):
        with self.lock:
            if not self.undo: raise RuntimeError("Too late: the change was already rolled back.")
            if self.timer: self.timer.cancel()
            self.undo = self.timer = None

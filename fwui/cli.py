"""Application and privileged-helper entry points."""
import sys

from .helper import Helper

# Keep helper startup independent from the Tk window imports
def main(entry_path):
    if "--helper" in sys.argv:
        Helper().serve()
    else:
        from .ui import FirewallUI
        FirewallUI(entry_path).run()

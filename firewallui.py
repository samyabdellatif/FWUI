#!/usr/bin/env python3
"""Launcher for the Firewall UI package."""
import os
import sys

# Find package modules in both the source checkout and installed layout
entry_path = os.path.realpath(__file__)
script_dir = os.path.dirname(entry_path)
install_dir = os.path.abspath(os.path.join(script_dir, "..", "lib", "firewallui"))
for package_root in (script_dir, install_dir):
    if os.path.isdir(os.path.join(package_root, "fwui")):
        sys.path.insert(0, package_root)
        break

from fwui.cli import main

if __name__ == "__main__":
    main(entry_path)

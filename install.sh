#!/bin/sh
# Run from the cloned repo: sudo ./install.sh
set -e
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
if ! python3 -c 'import tkinter' 2>/dev/null; then
  if command -v apt-get >/dev/null; then apt-get install -y python3-tk
  elif command -v dnf >/dev/null; then dnf install -y python3-tkinter
  elif command -v pacman >/dev/null; then pacman -S --noconfirm tk
  elif command -v zypper >/dev/null; then zypper install -y python3-tk
  elif command -v apk >/dev/null; then apk add python3-tkinter
  else echo "Install Python 3 with Tkinter first"; exit 1; fi
fi
# Install the launcher and its modular Python package
install -Dm755 firewallui.py /usr/local/bin/firewallui
install -d /usr/local/lib/firewallui/fwui
install -m644 fwui/*.py /usr/local/lib/firewallui/fwui/

# Install the desktop launcher
mkdir -p /usr/local/share/applications
printf '[Desktop Entry]\nType=Application\nName=Firewall UI\nExec=/usr/local/bin/firewallui\nIcon=security-high\nCategories=System;Security;\n' > /usr/local/share/applications/firewallui.desktop
echo "Installed. Run: firewallui"

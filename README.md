# FWUI

A lightweight GUI for **nftables** and **iptables/ip6tables** on Linux. Python 3 + Tkinter, no pip packages.

![FWUI screenshot](FWUI.png)

## Install

    git clone https://github.com/samyabdellatif/FWUI
    cd FWUI && sudo ./install.sh

## Safety

- The window runs unprivileged; a helper is started through pkexec (one prompt).
- Every change reverts unless you press **Keep**.
- **Save** makes changes persistent (old file kept as `.bak`). Enable your distro's nftables/iptables restore service to load it at boot.
- iptables-nft tables are read-only in nftables mode.

## Limits

Sets, maps, flowtables and other advanced objects are not edited in the form. Advanced rule matches can be typed as rule text.

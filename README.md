# FWUI

A friendly Linux desktop app for managing network traffic and provide simpler experience for non-tech users.
the app uses **hosts** file besides **nftables** and **iptables/ip6tables** to handle user requests.

## Screenshots

### Simple mode
![Simple mode](simple-mode.png)

### Advanced mode
![Advanced mode](advanced-mode.png)

### Website blocking
![Website blocking](website-blocking.png)

## Features
- Guided wizard to allow or block incoming/outgoing traffic by service, port, or IP/network.
- Plain-language rule descriptions, with an Advanced mode for native firewall rules.
- Block and manage exact website host names through tagged `/etc/hosts` entries.
- New firewall changes automatically revert after 20 seconds unless you choose **Keep**.
- **Save** writes firewall rules to the system startup configuration.

## Install

    git clone https://github.com/samyabdellatif/FWUI
    cd FWUI && sudo ./install.sh

Website blocks apply device-wide and match exact host names. Add names such as `youtube.com` and `www.youtube.com` separately; subdomains, other site services, cached connections, VPNs, or encrypted DNS may bypass them. Remove FWUI-managed entries from **Websites**.

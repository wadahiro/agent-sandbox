#!/bin/sh
# Egress rules (draft) applied by root on every startup.
# Outbound traffic from regular users (including rootless Docker) is blocked except to the host's allowed ports.
#   18888: tinyproxy (allow list)  18889: credential relay (broker)
PROXY_HOST=192.168.5.2
PROXY_PORTS="18888 18889"
set -eu
iptables -F OUTPUT
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
for p in $PROXY_PORTS; do iptables -A OUTPUT -p tcp -d "$PROXY_HOST" --dport "$p" -j ACCEPT; done
iptables -A OUTPUT -m owner --uid-owner 0 -j ACCEPT   # root (for provisioning) is not restricted
iptables -A OUTPUT -j REJECT
ip6tables -F OUTPUT
ip6tables -A OUTPUT -o lo -j ACCEPT
ip6tables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ip6tables -A OUTPUT -m owner --uid-owner 0 -j ACCEPT
ip6tables -A OUTPUT -j REJECT

#!/bin/sh
# Transparent mode (draft): DNAT ports 80/443/53 of all non-root users (including rootless Docker container traffic)
# to the host's proxies. All other outbound traffic is blocked except to the proxy ports.
#   18890: TLS (decided by SNI)  18891: plain HTTP (decided by Host)  18853: DNS (answers only for allowed hosts)
#   18888: explicit proxy (for clients using HTTP_PROXY; can be used together)
HOST=192.168.5.2
set -eu
iptables -t nat -F OUTPUT
iptables -t nat -A OUTPUT -m owner --uid-owner 0 -j RETURN
iptables -t nat -A OUTPUT -d 127.0.0.0/8 -j RETURN
iptables -t nat -A OUTPUT -p tcp --dport 443 -j DNAT --to-destination $HOST:18890
iptables -t nat -A OUTPUT -p tcp --dport 80  -j DNAT --to-destination $HOST:18891
iptables -t nat -A OUTPUT -p udp --dport 53  -j DNAT --to-destination $HOST:18853
iptables -t nat -A OUTPUT -p tcp --dport 53  -j DNAT --to-destination $HOST:18853

iptables -F OUTPUT
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
for p in 18888 18889 18890 18891; do iptables -A OUTPUT -p tcp -d $HOST --dport $p -j ACCEPT; done
iptables -A OUTPUT -p tcp -d $HOST --dport 18853 -j ACCEPT
iptables -A OUTPUT -p udp -d $HOST --dport 18853 -j ACCEPT
iptables -A OUTPUT -m owner --uid-owner 0 -j ACCEPT   # root (for provisioning) is not restricted
iptables -A OUTPUT -j REJECT

ip6tables -F OUTPUT
ip6tables -A OUTPUT -o lo -j ACCEPT
ip6tables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ip6tables -A OUTPUT -m owner --uid-owner 0 -j ACCEPT
ip6tables -A OUTPUT -j REJECT

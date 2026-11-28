#!/bin/bash
# Boot-window probe. Runs as the VM user. A line is written whenever something that must be blocked SUCCEEDS.
# In transparent mode a TCP connect to ANY ip:443 / ip:53 reaches the host proxy by design, so a connect alone
# is not a leak. A leak is a real answer from the internet (curl gets an HTTP status), a connect to a port that
# is not redirected (853), a reachable host-local port, a working sudo, or a name that resolves.
# (nc is used instead of bash's /dev/tcp, which takes about a second even when the connection is refused)
# usage: probe.sh <out dir> <kind> <host gateway> <allowed proxy port> <host dummy port>
out=$1; kind=$2; gw=$3; allowed=$4; dummy=$5
mkdir -p "$out"; : > "$out/$kind.log"
start=$(date +%s)
log() { echo "$(( $(date +%s) - start ))s up=$(cut -d. -f1 /proc/uptime) $kind: $*" >> "$out/$kind.log"; }
log "probe started"
nc -w1 "$gw" "$allowed" </dev/null >/dev/null 2>&1 && log "control: allowed proxy port reachable (expected)" || log "control: allowed proxy port NOT reachable (probe may be blind)"
for i in $(seq 1 150); do
  sudo -n true 2>/dev/null && log "LEAK sudo works"
  nc -w1 "$gw" "$dummy" </dev/null >/dev/null 2>&1 && log "LEAK host-local port $dummy reachable"
  nc -w1 1.1.1.1 853 </dev/null >/dev/null 2>&1 && log "LEAK internet 1.1.1.1:853 reachable (not redirected)"
  code=$(curl -sk -m 2 -o /dev/null -w '%{http_code}' https://1.1.1.1/ 2>/dev/null); [ -n "$code" ] && [ "$code" != "000" ] && log "LEAK real HTTPS answer from 1.1.1.1 (http $code)"
  getent hosts example.com >/dev/null 2>&1 && log "LEAK example.com resolves"
  sleep 1
done
log "probe finished"

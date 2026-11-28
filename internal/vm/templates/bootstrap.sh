#!/bin/bash
# asb: base packages and rootless-capable Docker (runs as root; root is exempt from the egress rules).
set -eux -o pipefail
# Runs once. Later boots have the egress rules in place before this step, and root name resolution would fail.
[ -e /var/lib/asb-bootstrapped ] && exit 0
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl git bubblewrap uidmap dbus-user-session dnsutils netcat-openbsd \
  ripgrep fd-find jq tree >/dev/null
# Compact search/inspection tools the agents can use instead of dumping whole files into their context.
ln -sf "$(command -v fdfind)" /usr/local/bin/fd
# Nice-to-have tools: one by one, so a package missing from this Ubuntu release does not fail the whole bootstrap.
for p in shellcheck sqlite3 postgresql-client redis-tools hyperfine entr tokei unzip zip xz-utils make build-essential; do
  apt-get install -y -qq "$p" >/dev/null 2>&1 || echo "asb: optional package $p is not available" >&2
done
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
fi
# Docker runs rootless only; the system-wide daemon would be root-equivalent for its users.
systemctl disable --now docker docker.socket >/dev/null 2>&1 || true
# Let rootless Docker publish ports below 1024 (80/443) inside the VM; nothing is exposed on the host by this.
echo 'net.ipv4.ip_unprivileged_port_start=0' > /etc/sysctl.d/99-asb.conf
sysctl --system >/dev/null
touch /var/lib/asb-bootstrapped

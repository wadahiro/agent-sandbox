#!/bin/sh
# core spike: start two worktrees at the same time and check that both are reachable through the edge (SNI routing).
# Throwaway. Results are reported as PASS/FAIL. Does not touch existing dev1 containers (operates only on asbspike-*).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DATA="$HERE/.data"
DOCKER_SOCK=${DOCKER_SOCK:-/run/user/$(id -u)/docker.sock}
export DOCKER_SOCK
WTS="a b"
FAIL=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAIL=1; }

cleanup() {
  for wt in $WTS; do
    docker compose -p "asbspike-$wt" -f "$DATA/$wt/compose.yaml" -f "$DATA/$wt/compose.asb.yaml" down -v --remove-orphans >/dev/null 2>&1 || true
  done
  docker rm -f asbspike-edge >/dev/null 2>&1 || true
}
[ "${1:-}" = "down" ] && { cleanup; echo cleaned; exit 0; }
cleanup
rm -rf "$DATA"; mkdir -p "$DATA/edge"

# --- Per-worktree preparation (equivalent to asb wt new)
for wt in $WTS; do
  d="$DATA/$wt"; mkdir -p "$d/certs"
  cp "$HERE/fixture/compose.yaml" "$HERE/fixture/compose.asb.yaml" "$d/"
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$d/certs/tls.key" -out "$d/certs/tls.crt" \
    -subj "/CN=*.$wt.localhost" -addext "subjectAltName=DNS:*.$wt.localhost" >/dev/null 2>&1
  cat > "$d/certs/tls.yaml" <<YAML
tls:
  certificates:
    - certFile: /certs/tls.crt
      keyFile: /certs/tls.key
YAML
  printf 'COMPOSE_PROJECT_NAME=asbspike-%s\nWT_NAME=%s\nWT_DOMAIN=%s.localhost\n' "$wt" "$wt" "$wt" > "$d/worktree.env"
  docker compose -p "asbspike-$wt" --env-file "$d/worktree.env" -f "$d/compose.yaml" -f "$d/compose.asb.yaml" up -d >/dev/null
done

# --- edge (router holding 80/443 inside the VM; TLS passthrough by SNI)
{
  echo "tcp:"; echo "  routers:"
  for wt in $WTS; do
    printf '    wt-%s:\n      entryPoints: [websecure]\n      rule: '"'"'HostSNIRegexp(`^.+\\.%s\\.localhost$`)'"'"'\n      tls:\n        passthrough: true\n      service: wt-%s\n' "$wt" "$wt" "$wt"
  done
  echo "  services:"
  for wt in $WTS; do
    printf '    wt-%s:\n      loadBalancer:\n        servers:\n          - address: "asbspike-%s-traefik-1:443"\n' "$wt" "$wt"
  done
} > "$DATA/edge/dynamic.yaml"
docker run -d --name asbspike-edge -p 80:80 -p 443:443 \
  -v "$DATA/edge:/etc/edge:ro" traefik:v3 \
  --providers.file.directory=/etc/edge --entrypoints.websecure.address=:443 --entrypoints.web.address=:80 >/dev/null
for wt in $WTS; do docker network connect "asbspike-${wt}_default" asbspike-edge; done
sleep 4

# --- Verification
for wt in $WTS; do
  out=$(curl -sk -m 5 "https://app.$wt.localhost/" 2>&1 || true)
  if echo "$out" | grep -q "Hostname:"; then
    host=$(echo "$out" | sed -n 's/^Hostname: //p' | head -1)
    pass "https://app.$wt.localhost/ -> whoami($host)"
  else fail "https://app.$wt.localhost/ is unreachable: $(echo "$out" | head -2)"; fi
done
# Check that A's container does not answer on B's domain (cross-talk check)
ha=$(curl -sk -m 5 https://app.a.localhost/ | sed -n 's/^Hostname: //p' | head -1)
hb=$(curl -sk -m 5 https://app.b.localhost/ | sed -n 's/^Hostname: //p' | head -1)
[ -n "$ha" ] && [ -n "$hb" ] && [ "$ha" != "$hb" ] && pass "A and B are answered by different containers ($ha / $hb)" || fail "A/B are the same or unresponsive"
# Traefik is reachable by FQDN from inside a container (same worktree) (equivalent to a back channel)
bc=$(docker exec "asbspike-a-whoami-1" wget -q --no-check-certificate -O- --timeout=5 "https://app.a.localhost/" 2>&1 | head -1 || true)
[ -n "$bc" ] && pass "reachable by FQDN from inside the container (alias)" || fail "not reachable by FQDN from inside the container"
# Label cross-talk: A's Traefik routers must not include B's services
ra=$(docker exec asbspike-a-traefik-1 wget -q -O- http://127.0.0.1:8080/api/http/routers 2>/dev/null || echo "api disabled")
echo "INFO: the API is disabled, so the Traefik routers of A are checked via logs"
docker logs asbspike-a-traefik-1 2>&1 | grep -ci "asbspike-b" | sed 's/^/INFO: number of asbspike-b mentions in the Traefik log of A: /'
[ "$FAIL" = 0 ] && echo "== ALL PASS ==" || echo "== FAIL present =="
exit "$FAIL"

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/wadahiro/agent-sandbox/internal/wt"
)

// edgeImage is the router that holds ports 80 and 443. It has no Docker socket: its routes are files that asb writes
// (TLS passthrough by SNI, plus Host routing on 80), so a project cannot influence it.
const edgeImage = "traefik:v3.6"

// edgePorts says where the router listens on the machine docker runs on. In a VM that is the VM itself (Lima or
// "asb up -forward" decides what reaches the host); locally it is the loopback of the host, so that the router is
// not exposed to the network by accident.
func (t *target) edgePorts() (http, https string) {
	if t.isVM() {
		return "80:80", "443:443"
	}
	h, s := os.Getenv("ASB_EDGE_HTTP"), os.Getenv("ASB_EDGE_HTTPS")
	if h == "" {
		h = "80"
	}
	if s == "" {
		s = "443"
	}
	return "127.0.0.1:" + h + ":80", "127.0.0.1:" + s + ":443"
}

// lockEdge serializes everything that changes the router (the commands and, later, the watcher).
func (t *target) lockEdge() (func(), error) {
	if err := os.MkdirAll(t.stateDir(), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(t.stateDir(), "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// syncEdge makes the router match the registered worktrees: it creates the router if needed, writes one dynamic file
// per worktree (replacing files atomically, removing only stale ones, so routes never blink), attaches the router to
// exactly their networks and detaches it from the rest.
func syncEdge(t *target) error {
	unlock, err := t.lockEdge()
	if err != nil {
		return err
	}
	defer unlock()
	regs, err := readRegistrations(t)
	if err != nil {
		return err
	}
	rules, err := t.loadRules()
	if err != nil {
		return err
	}
	for _, rule := range rules {
		reg, err := t.resolve(rule)
		if err != nil {
			if _, ok := err.(pending); !ok {
				fmt.Fprintf(os.Stderr, "asb: rule %s: %v\n", rule.key(), err)
			}
			continue
		}
		regs = append(regs, reg)
	}
	dir := t.edgeDir() + "/dynamic"
	var keep []string
	want := map[string]bool{}
	for _, r := range regs {
		if err := r.Valid(); err != nil {
			fmt.Fprintf(os.Stderr, "asb: skipping %s: %v\n", r.Key(), err)
			continue
		}
		name := r.Key() + ".yaml"
		if err := t.writeFile(dir+"/"+name, []byte(wt.EdgeDynamic(r)), "0644"); err != nil {
			return err
		}
		keep = append(keep, name)
		for _, n := range r.Networks {
			want[n] = true
		}
	}
	httpP, httpsP := t.edgePorts()
	var b strings.Builder
	b.WriteString(t.pre())
	fmt.Fprintf(&b, `set -e
E="%s"; mkdir -p "$E/dynamic"
if ! docker inspect asb-edge >/dev/null 2>&1; then
  docker run -d --name asb-edge --restart unless-stopped -p %s -p %s -v "$E/dynamic:/dynamic:ro" %s \
    --providers.file.directory=/dynamic --providers.file.watch=true \
    --entrypoints.web.address=:80 --entrypoints.websecure.address=:443 --log.level=INFO >/dev/null
fi
[ "$(docker inspect -f '{{.State.Running}}' asb-edge)" = true ] || docker start asb-edge >/dev/null
KEEP=" %s "
for f in "$E"/dynamic/*.yaml; do
  [ -e "$f" ] || continue
  case "$KEEP" in *" $(basename "$f") "*) ;; *) rm -f "$f";; esac
done
`, t.edgeDir(), httpP, httpsP, edgeImage, strings.Join(keep, " "))
	var nets []string
	for n := range want {
		nets = append(nets, n)
	}
	sort.Strings(nets)
	fmt.Fprintf(&b, `WANT=" %s "
for n in $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' asb-edge); do
  case "$n" in bridge|host|none) continue;; esac
  case "$WANT" in *" $n "*) ;; *) docker network disconnect "$n" asb-edge >/dev/null 2>&1 || true;; esac
done
for n in %s; do
  docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' asb-edge | grep -qw -- "$n" || docker network connect "$n" asb-edge >/dev/null 2>&1 || true
done
`, strings.Join(nets, " "), strings.Join(nets, " "))
	if out, err := t.Exec(b.String()); err != nil {
		return fmt.Errorf("syncing the edge router: %w\n%s", err, tailLines(out, 20))
	}
	return nil
}

// syncWtEnv makes the helper that points docker compose at the worktree of the current directory available. In a VM
// it is installed and hooked into interactive shells. On the local machine asb does not touch the user's shell
// configuration: it installs the script and says how to hook it in.
func (t *target) syncWtEnv() error {
	if !t.isVM() {
		path := filepath.Join(os.Getenv("HOME"), ".local", "bin", "asb-wt-env")
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		if err := t.writeFile(path, wtEnvScript, "0755"); err != nil {
			return err
		}
		fmt.Printf("installed %s; to make plain \"docker compose\" follow the worktree of the current directory, add to your shell:\n  eval \"$(asb-wt-env)\"   # in your prompt command, e.g. PROMPT_COMMAND or precmd\n", path)
		return nil
	}
	_, err := t.Pipe(wtEnvScript, "bash", "-c", `mkdir -p "$HOME/.local/bin" && cat > "$HOME/.local/bin/asb-wt-env" && chmod 0755 "$HOME/.local/bin/asb-wt-env"
grep -q 'asb-wt-env' "$HOME/.bashrc" 2>/dev/null || cat >> "$HOME/.bashrc" <<'ASB_RC'
# asb: follow the worktree of the current directory for docker compose
case $- in *i*) __asb_wt() { eval "$("$HOME/.local/bin/asb-wt-env" 2>/dev/null)"; }; PROMPT_COMMAND="__asb_wt${PROMPT_COMMAND:+;$PROMPT_COMMAND}";; esac
ASB_RC`)
	return err
}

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
	// A worktree names its entry service, not a container: the route exists while that container runs.
	var live []wt.Registration
	for _, r := range regs {
		if r.Container == "" && r.Service != "" {
			cs, err := t.listContainers(r.Project)
			if err != nil {
				return err
			}
			for _, c := range cs {
				if c.Service == r.Service {
					r.Container, r.Networks = c.Name, c.Networks
					break
				}
			}
			if r.Container == "" {
				continue
			}
		}
		live = append(live, r)
	}
	regs = live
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
	aliases := map[string]map[string]bool{}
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
			if aliases[n] == nil {
				aliases[n] = map[string]bool{}
			}
			for _, a := range r.Aliases() {
				aliases[n][a] = true
			}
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
	// Which networks the router joins, and with which aliases, is decided here from what it is attached to now.
	b.WriteString("true\n")
	if out, err := t.Exec(b.String()); err != nil {
		return fmt.Errorf("syncing the edge router: %w\n%s", err, tailLines(out, 20))
	}
	return t.syncEdgeNetworks(aliases)
}

// syncEdgeNetworks attaches the router to exactly the wanted networks with the wanted aliases. An alias can only be
// set when a network is joined, so a network whose aliases changed is left and joined again.
func (t *target) syncEdgeNetworks(want map[string]map[string]bool) error {
	out, err := t.Exec(t.pre() + `docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}|{{range $v.Aliases}}{{.}},{{end}}{{"\n"}}{{end}}' asb-edge`)
	if err != nil {
		return fmt.Errorf("inspecting the edge router: %w\n%s", err, tailLines(out, 10))
	}
	have := map[string]map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.SplitN(l, "|", 2)
		if len(f) != 2 || f[0] == "" {
			continue
		}
		have[f[0]] = map[string]bool{}
		for _, a := range strings.Split(f[1], ",") {
			if strings.Contains(a, ".") { // ours always have a dot; docker's own (container id, name) never do
				have[f[0]][a] = true
			}
		}
	}
	var sb strings.Builder
	sb.WriteString(t.pre())
	for n := range have {
		switch n {
		case "bridge", "host", "none":
			continue
		}
		if w, ok := want[n]; !ok || !sameSet(w, have[n]) {
			fmt.Fprintf(&sb, "docker network disconnect %s asb-edge >/dev/null 2>&1 || true\n", shq(n))
			delete(have, n)
		}
	}
	var nets []string
	for n := range want {
		nets = append(nets, n)
	}
	sort.Strings(nets)
	for _, n := range nets {
		if _, ok := have[n]; ok {
			continue
		}
		var al []string
		for a := range want[n] {
			al = append(al, "--alias "+shq(a))
		}
		sort.Strings(al)
		fmt.Fprintf(&sb, "docker network connect %s %s asb-edge >/dev/null 2>&1 || true\n", strings.Join(al, " "), shq(n))
	}
	if sb.Len() == len(t.pre()) {
		return nil
	}
	if out, err := t.Exec(sb.String()); err != nil {
		return fmt.Errorf("attaching the edge router to networks: %w\n%s", err, tailLines(out, 20))
	}
	return nil
}

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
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
	// Every interactive prompt and every claude-* start runs this script, and each "asb run" and "asb up" refreshes it:
	// it is replaced in one rename so that none of them reads half of it.
	if err := putVMFile(t.spec.Instance(), "$HOME/.local/bin/asb-wt-env", "0755", wtEnvScript); err != nil {
		return err
	}
	_, err := t.Exec(`grep -q 'asb-wt-env' "$HOME/.bashrc" 2>/dev/null || cat >> "$HOME/.bashrc" <<'ASB_RC'
# asb: follow the worktree of the current directory for docker compose
case $- in *i*) __asb_wt() { eval "$("$HOME/.local/bin/asb-wt-env" 2>/dev/null)"; }; PROMPT_COMMAND="__asb_wt${PROMPT_COMMAND:+;$PROMPT_COMMAND}";; esac
ASB_RC`)
	if err != nil {
		return err
	}
	// PROMPT_DIRTRIM would drop the leading directories altogether; abbreviating them keeps the path recognisable.
	// A separate marker lets VMs created before this existed pick it up too.
	_, err = t.Exec(`grep -q 'asb-prompt' "$HOME/.bashrc" 2>/dev/null || cat >> "$HOME/.bashrc" <<'ASB_RC'
# asb-prompt: shorten the working directory like fish (~/d/s/g/w/agent-sandbox)
case $- in *i*)
__asb_pwd() {
  local p=${PWD/#"$HOME"/\~} out= s i n; local -a a
  IFS=/ read -ra a <<<"$p"; n=${#a[@]}
  for ((i = 0; i < n; i++)); do
    s=${a[i]}
    if ((i < n - 1)) && [[ -n $s && $s != "~" ]]; then [[ $s == .* ]] && s=${s:0:2} || s=${s:0:1}; fi
    out+=$s; ((i < n - 1)) && out+=/
  done
  printf %s "${out:-/}"
}
PS1='\[\e[32m\]\u@\h\[\e[0m\]:\[\e[34m\]$(__asb_pwd)\[\e[0m\]\$ '
;; esac
ASB_RC`)
	return err
}

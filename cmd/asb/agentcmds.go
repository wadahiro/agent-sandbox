package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/wadahiro/agent-sandbox/internal/agents"
	"github.com/wadahiro/agent-sandbox/internal/home"
	"github.com/wadahiro/agent-sandbox/internal/keeper"
	"github.com/wadahiro/agent-sandbox/internal/lima"
	"github.com/wadahiro/agent-sandbox/internal/vm"
)

var knownAgents = []string{"claude", "codex"}

// knownTools are helper programs installed the same way (fetched and verified on the host, then copied in).
var knownTools = vm.KnownTools

func isAgent(a string) bool {
	for _, k := range knownAgents {
		if k == a {
			return true
		}
	}
	return false
}

// runningSpec loads the VM and insists that it is running.
func runningSpec(name string) (vm.Spec, error) {
	spec, err := vm.Load(name)
	if err != nil {
		return spec, err
	}
	if st, _ := lima.Status(spec.Instance()); st != "Running" {
		return spec, fmt.Errorf("the VM is not running (state %q); start it with: asb up %s", st, name)
	}
	return spec, nil
}

// applyProfile writes the proxy profile that matches the VM's state (normal or login window) and reloads the proxy.
func applyProfile(spec vm.Spec) error {
	if err := ensureProviderDummies(spec); err != nil {
		return err
	}
	for _, n := range providerNames(spec) {
		if err := providerKeyProblem(spec.Providers[n]); err != nil {
			fmt.Fprintf(os.Stderr, "asb: provider %s: %v\n", n, err)
		} else {
			warnLooseKeyFile(n, spec.Providers[n])
		}
	}
	pc, err := spec.Profile()
	if err != nil {
		return err
	}
	if err := writeProfile(spec.Name, pc); err != nil {
		return err
	}
	if err := ensureProxy(); err != nil {
		return err
	}
	return waitListening(spec.Ports.Explicit, 10*time.Second)
}

// healStaleLoginWindow closes a login window that was left open (for example because asb was killed).
func healStaleLoginWindow(spec *vm.Spec) error {
	if spec.LoginWindow == "" {
		return nil
	}
	fmt.Fprintf(os.Stderr, "asb: closing a stale %s login window\n", spec.LoginWindow)
	spec.LoginWindow = ""
	if err := spec.Save(); err != nil {
		return err
	}
	return applyProfile(*spec)
}

func vmArch(instance string) (string, error) {
	out, err := lima.Exec(instance, "uname -m")
	if err != nil {
		return "", err
	}
	switch strings.TrimSpace(out) {
	case "aarch64", "arm64":
		return "arm64", nil
	case "x86_64", "amd64":
		return "amd64", nil
	}
	return "", fmt.Errorf("unsupported VM architecture %q", strings.TrimSpace(out))
}

// ensureCA puts the proxy CA certificate (public part only) into the VM; agents are told to trust it through environment variables.
func ensureCA(instance string) error {
	pem, err := os.ReadFile(filepath.Join(home.CADir(), "ca.pem"))
	if err != nil {
		return fmt.Errorf("the proxy CA does not exist yet: %w", err)
	}
	return putVMFile(instance, "$HOME/.asb/ca.pem", "0644", pem)
}

// ---- install ----

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	name, rest, err := needName(fs, args)
	if err != nil {
		return err
	}
	fs.Parse(rest)
	want := fs.Args()
	if len(want) == 0 {
		want = append(append([]string{}, knownAgents...), knownTools...)
	}
	for _, a := range want {
		if !isAgent(a) && !isTool(a) {
			return fmt.Errorf("unknown agent or tool %q (known: %s, %s)", a, strings.Join(knownAgents, ", "), strings.Join(knownTools, ", "))
		}
	}
	spec, err := runningSpec(name)
	if err != nil {
		return err
	}
	arch, err := vmArch(spec.Instance())
	if err != nil {
		return err
	}
	f := agents.NewFetcher(filepath.Join(home.Root(), "cache", "agents"))
	f.Log = func(format string, a ...any) { fmt.Printf(format+"\n", a...) }
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if spec.Agents == nil {
		spec.Agents = map[string]vm.AgentState{}
	}
	for _, a := range want {
		if isTool(a) {
			ver, err := installTool(ctx, f, spec, arch, a)
			if err != nil {
				return fmt.Errorf("%s: %w", a, err)
			}
			fmt.Printf("installed %s %s\n", a, ver)
			continue
		}
		var ver string
		switch a {
		case "claude":
			ver, err = installClaude(ctx, f, spec, arch)
		case "codex":
			ver, err = installCodex(ctx, f, spec, arch)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", a, err)
		}
		st := spec.Agents[a]
		st.Installed, st.Version = true, ver
		spec.Agents[a] = st
		if err := spec.Save(); err != nil {
			return err
		}
		fmt.Printf("installed %s %s\n", a, ver)
		if a == "claude" {
			prepareClaudeCommands(spec)
		}
	}
	return nil
}

func installTool(ctx context.Context, f *agents.Fetcher, spec vm.Spec, arch, tool string) (string, error) {
	if tool == "mise" {
		return installMise(ctx, f, spec, arch)
	}
	return installAstGrep(ctx, f, spec, arch)
}

// ensureTools installs the listed tools that the VM does not have yet. A failure is reported but does not undo the
// start of the VM: asb install NAME TOOL retries it.
func ensureTools(spec vm.Spec, tools []string) {
	var missing []string
	for _, t := range tools {
		if _, err := lima.Exec(spec.Instance(), `test -x "$HOME/.local/bin/`+t+`"`); err != nil {
			missing = append(missing, t)
		}
	}
	if len(missing) == 0 {
		return
	}
	arch, err := vmArch(spec.Instance())
	if err != nil {
		fmt.Fprintf(os.Stderr, "asb: could not install %s: %v\n", strings.Join(missing, ", "), err)
		return
	}
	f := agents.NewFetcher(filepath.Join(home.Root(), "cache", "agents"))
	f.Log = func(format string, a ...any) { fmt.Printf(format+"\n", a...) }
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	for _, t := range missing {
		ver, err := installTool(ctx, f, spec, arch, t)
		if err != nil {
			fmt.Fprintf(os.Stderr, "asb: could not install %s: %v (retry: asb install %s %s)\n", t, err, spec.Name, t)
			continue
		}
		fmt.Printf("installed %s %s\n", t, ver)
	}
}

// ensureMiseTools installs the mise tools asb.yaml lists that the VM does not have yet, as the VM user, so the
// downloads go through the proxy like everything else. A failure is reported and does not undo the start of the VM.
func ensureMiseTools(spec vm.Spec, tools []string) {
	for _, t := range tools {
		mise := `"$HOME/.local/bin/mise"`
		if _, err := lima.Exec(spec.Instance(), mise+" where '"+t+"' >/dev/null 2>&1"); err == nil {
			continue
		}
		fmt.Printf("installing %s with mise...\n", t)
		if out, err := lima.Exec(spec.Instance(), mise+" use -g '"+t+"' 2>&1"); err != nil {
			fmt.Fprintf(os.Stderr, "asb: could not install %s with mise: %v\n%s\n(is allow_presets: [mise] set? retry: asb up)\n", t, err, strings.TrimSpace(out))
		}
	}
}

func isTool(a string) bool {
	for _, k := range knownTools {
		if k == a {
			return true
		}
	}
	return false
}

func installAstGrep(ctx context.Context, f *agents.Fetcher, spec vm.Spec, arch string) (string, error) {
	art, err := f.AstGrep(ctx, arch)
	if err != nil {
		return "", err
	}
	fmt.Printf("copying ast-grep %s into the VM...\n", art.Version)
	if err := lima.Copy(spec.Instance(), art.Path, "/tmp/asb-ast-grep.zip"); err != nil {
		return "", err
	}
	// Extract only the two executables, by name, without trusting any path stored in the archive.
	script := `set -e
mkdir -p "$HOME/.local/bin"
python3 - <<'PY'
import os, zipfile
z = zipfile.ZipFile("/tmp/asb-ast-grep.zip")
for n in ("ast-grep", "sg"):
    data = z.read(n)
    p = os.path.expanduser("~/.local/bin/" + n)
    open(p + ".new", "wb").write(data)
    os.chmod(p + ".new", 0o755)
    os.replace(p + ".new", p)
PY
rm -f /tmp/asb-ast-grep.zip
"$HOME/.local/bin/ast-grep" --version`
	out, err := lima.Exec(spec.Instance(), script)
	if err != nil {
		return "", fmt.Errorf("installing in the VM: %w\n%s", err, out)
	}
	return art.Version, nil
}

func installMise(ctx context.Context, f *agents.Fetcher, spec vm.Spec, arch string) (string, error) {
	art, err := f.Mise(ctx, arch)
	if err != nil {
		return "", err
	}
	fmt.Printf("copying mise %s into the VM...\n", art.Version)
	if err := lima.Copy(spec.Instance(), art.Path, "/tmp/asb-mise"); err != nil {
		return "", err
	}
	script := `set -e
mkdir -p "$HOME/.local/bin"
install -m 0755 /tmp/asb-mise "$HOME/.local/bin/mise"; rm -f /tmp/asb-mise
# The shims are what puts java, mvn, node... on the PATH; asb run adds them itself, a login shell needs this line.
grep -qs 'mise/shims' "$HOME/.profile" || printf '\n# asb: tools installed by mise\nexport PATH="$HOME/.local/share/mise/shims:$PATH"\n' >> "$HOME/.profile"
"$HOME/.local/bin/mise" --version`
	out, err := lima.Exec(spec.Instance(), script)
	if err != nil {
		return "", fmt.Errorf("installing in the VM: %w\n%s", err, out)
	}
	return art.Version, nil
}

func installClaude(ctx context.Context, f *agents.Fetcher, spec vm.Spec, arch string) (string, error) {
	art, err := f.Claude(ctx, arch)
	if err != nil {
		return "", err
	}
	fmt.Printf("copying Claude Code %s into the VM...\n", art.Version)
	if err := lima.Copy(spec.Instance(), art.Path, "/tmp/asb-claude-installer"); err != nil {
		return "", err
	}
	// `claude install` would fetch the version list from downloads.claude.ai, which the VM cannot reach. It only puts the
	// binary under ~/.local/share/claude/versions and links it from ~/.local/bin, so do exactly that.
	script := fmt.Sprintf(`set -e
V=%q
mkdir -p "$HOME/.local/share/claude/versions" "$HOME/.local/bin"
install -m 0755 /tmp/asb-claude-installer "$HOME/.local/share/claude/versions/$V"
ln -sfn "$HOME/.local/share/claude/versions/$V" "$HOME/.local/bin/claude"
rm -f /tmp/asb-claude-installer
"$HOME/.local/bin/claude" --version`, art.Version)
	out, err := lima.Exec(spec.Instance(), script)
	if err != nil {
		return "", fmt.Errorf("installing in the VM: %w\n%s", err, out)
	}
	return art.Version, nil
}

func installCodex(ctx context.Context, f *agents.Fetcher, spec vm.Spec, arch string) (string, error) {
	art, err := f.Codex(ctx, arch)
	if err != nil {
		return "", err
	}
	fmt.Printf("copying Codex %s into the VM...\n", art.Version)
	if err := lima.Copy(spec.Instance(), art.Path, "/tmp/asb-codex-package.tar.gz"); err != nil {
		return "", err
	}
	// Same layout as the official installer; the package lives under CODEX_HOME, which asb points at ~/.asb/codex.
	script := fmt.Sprintf(`set -e
CH="$HOME/.asb/codex"; ROOT="$CH/packages/standalone"; REL="$ROOT/releases/%s-%s"
mkdir -p "$ROOT/releases"; rm -rf "$REL"; mkdir -p "$REL"
tar -xzf /tmp/asb-codex-package.tar.gz -C "$REL"
rm -f /tmp/asb-codex-package.tar.gz
chmod 0755 "$REL/bin/codex" "$REL/bin/codex-code-mode-host" "$REL/codex-path/rg"
[ -f "$REL/codex-resources/bwrap" ] && chmod 0755 "$REL/codex-resources/bwrap"
[ -f "$REL/bin/codex-exec-server" ] && chmod 0755 "$REL/bin/codex-exec-server"
ln -sf bin/codex "$REL/codex"
ln -sfn "$REL" "$ROOT/current"
mkdir -p "$HOME/.local/bin"; ln -sfn "$ROOT/current/bin/codex" "$HOME/.local/bin/codex"
CODEX_HOME="$CH" "$HOME/.local/bin/codex" --version`, art.Version, art.Target)
	out, err := lima.Exec(spec.Instance(), script)
	if err != nil {
		return "", fmt.Errorf("installing in the VM: %w\n%s", err, out)
	}
	return art.Version, nil
}

// ---- login ----

// cmdLogin opens a login window for one agent, lets the user log in inside the VM, moves the real credentials to the
// host's keeper, replaces them in the VM with dummies, proves that the VM holds no real secret and closes the window.
func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	name, rest, err := needName(fs, args)
	if err != nil {
		return err
	}
	fs.Parse(rest)
	if fs.NArg() != 1 || !isAgent(fs.Arg(0)) {
		return fmt.Errorf("usage: asb login NAME %s", strings.Join(knownAgents, "|"))
	}
	agent := fs.Arg(0)
	spec, err := runningSpec(name)
	if err != nil {
		return err
	}
	if !spec.Agents[agent].Installed {
		return fmt.Errorf("%s is not installed in this VM; run: asb install %s %s", agent, name, agent)
	}
	if err := healStaleLoginWindow(&spec); err != nil {
		return err
	}

	// open the window; whatever happens afterwards, close it again
	spec.LoginWindow = agent
	if err := spec.Save(); err != nil {
		return err
	}
	closed := false
	closeWindow := func() {
		if closed {
			return
		}
		closed = true
		spec.LoginWindow = ""
		if err := spec.Save(); err != nil {
			fmt.Fprintln(os.Stderr, "asb: could not save the state:", err)
		}
		if err := applyProfile(spec); err != nil {
			fmt.Fprintln(os.Stderr, "asb: could not restore the proxy profile:", err)
		}
	}
	defer closeWindow()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() { <-sig; closeWindow(); os.Exit(130) }()

	if err := applyProfile(spec); err != nil {
		return err
	}
	if err := waitLoginHosts(spec, agent); err != nil {
		return err
	}
	fmt.Printf("login window for %s is open (it closes when you are done).\n", agent)

	switch agent {
	case "claude":
		fmt.Println("In Claude Code: type /login, open the URL in your browser, paste the code, then type /exit.")
		err = lima.Shell(spec.Instance(), "bash", "-c", `mkdir -p "$HOME/.asb/claude" && cd "$HOME" && CLAUDE_CONFIG_DIR="$HOME/.asb/claude" exec "$HOME/.local/bin/claude"`)
	case "codex":
		err = lima.Shell(spec.Instance(), "bash", "-c", `mkdir -p "$HOME/.asb/codex" && CODEX_HOME="$HOME/.asb/codex" exec "$HOME/.local/bin/codex" login --device-auth`)
	}
	if err != nil {
		return fmt.Errorf("the login session ended with an error: %w", err)
	}
	if err := harvest(spec, agent); err != nil {
		return err
	}
	st := spec.Agents[agent]
	st.LoggedIn = true
	spec.Agents[agent] = st
	closeWindow() // saves LoggedIn together with the cleared window and switches the proxy to the normal profile
	fmt.Printf("logged in. The real credentials are in %s; the VM only has dummies.\n", keeper.Dir(name))
	fmt.Printf("Start it with: asb run %s %s\n", name, agent)
	return nil
}

// waitLoginHosts waits until the reloaded proxy resolves the agent's login host inside the VM.
func waitLoginHosts(spec vm.Spec, agent string) error {
	host := map[string]string{"claude": "platform.claude.com", "codex": "auth.openai.com"}[agent]
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if out, _ := lima.Exec(spec.Instance(), "getent hosts "+host); strings.Contains(out, "198.18.0.1") {
			return nil
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("the proxy did not open the login window in time (see %s)", home.ProxyLog())
}

// harvest moves the real credentials out of the VM into the keeper, leaves dummies behind and checks that no real secret remains.
func harvest(spec vm.Spec, agent string) error {
	name := spec.Name
	var real, dummy []byte
	var secrets []string
	var credPath string
	switch agent {
	case "claude":
		credPath = "$HOME/.asb/claude/.credentials.json"
		out, err := lima.Exec(spec.Instance(), `cat `+credPath)
		if err != nil || strings.TrimSpace(out) == "" {
			return errors.New("no credentials were created; did the login complete? (run asb login again)")
		}
		real = []byte(out)
		d, tok, err := keeper.ClaudeDummy(real)
		if err != nil {
			return err
		}
		dummy, secrets = d, keeper.ClaudeSecrets(real)
		if err := keeper.Write(keeper.ClaudeCreds(name), real); err != nil {
			return err
		}
		if err := keeper.Write(keeper.DummyClaude(name), []byte(tok)); err != nil {
			return err
		}
	case "codex":
		credPath = "$HOME/.asb/codex/auth.json"
		out, err := lima.Exec(spec.Instance(), `cat `+credPath)
		if err != nil || strings.TrimSpace(out) == "" {
			return errors.New("no credentials were created; did the login complete? (run asb login again)")
		}
		real = []byte(out)
		d, dummyTok, realTok, err := keeper.CodexDummy(real)
		if err != nil {
			return err
		}
		dummy, secrets = d, keeper.CodexSecrets(real)
		if err := keeper.Write(keeper.CodexAuth(name), real); err != nil {
			return err
		}
		if err := keeper.Write(keeper.CodexAccess(name), []byte(realTok)); err != nil {
			return err
		}
		if err := keeper.Write(keeper.DummyCodex(name), []byte(dummyTok)); err != nil {
			return err
		}
	}
	// Overwrite the real credentials in the VM with the dummies (the real ones are safe in the keeper now).
	if _, err := lima.Pipe(spec.Instance(), dummy, "bash", "-c", `umask 077; cat > `+credPath); err != nil {
		return fmt.Errorf("writing the dummy credentials into the VM: %w", err)
	}
	hits, err := findSecrets(spec.Instance(), secrets)
	if err != nil {
		return err
	}
	if len(hits) > 0 {
		return fmt.Errorf("a real secret was found in the VM at: %s\n(the login window is closed; the credentials in the keeper are valid, but the VM must not be used until those files are removed)", strings.Join(hits, ", "))
	}
	fmt.Println("verified: none of the real tokens exist anywhere in the VM's home directory or /tmp.")
	return nil
}

// findSecrets searches the VM's home directory and /tmp for the given strings and returns the files that contain them.
func findSecrets(instance string, secrets []string) ([]string, error) {
	if len(secrets) == 0 {
		return nil, errors.New("no secrets to look for")
	}
	// -xdev keeps the search on the VM's own disk: the host's directories mounted under $HOME (a ~/.m2/repository of
	// tens of GB, say) are other filesystems. The rootless Docker data directory is pruned too: it is tens of GB of
	// image layers and volumes, mostly unreadable to the user. Scanning both with grep -r took minutes.
	script := `f=$(mktemp); cat > "$f"; find "$HOME" /tmp -xdev -path "$HOME/.local/share/docker" -prune -o -type f ! -path "$f" -print0 2>/dev/null | xargs -0 -r grep -IlF -f "$f" 2>/dev/null; rm -f "$f"; true`
	out, err := lima.Pipe(instance, []byte(strings.Join(secrets, "\n")+"\n"), "bash", "-c", script)
	if err != nil {
		return nil, err
	}
	var hits []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if l != "" {
			hits = append(hits, l)
		}
	}
	return hits, nil
}

// ---- run ----

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	autonomy := fs.String("autonomy", "", "how far the agent may act without asking: ask, edits, allowlist, auto, full (default: the VM's setting, else ask)")
	fs.StringVar(autonomy, "a", "", "short for -autonomy")
	provider := fs.String("provider", "", "which provider Claude Code talks to: saas or a name under providers: in asb.yaml (default: the VM's default_provider, else saas)")
	name, rest, err := needName(fs, args)
	if err != nil {
		return err
	}
	fs.Parse(rest)
	rest = fs.Args()
	if len(rest) == 0 || !isAgent(rest[0]) {
		return fmt.Errorf("usage: asb run NAME %s [args...]", strings.Join(knownAgents, "|"))
	}
	agent, agentArgs := rest[0], rest[1:]
	if len(agentArgs) > 0 && agentArgs[0] == "--" {
		agentArgs = agentArgs[1:]
	}
	spec, err := runningSpec(name)
	if err != nil {
		return err
	}
	if *autonomy == "" {
		*autonomy = spec.Autonomy
	}
	if *autonomy == "" {
		*autonomy = "ask"
	}
	if !vm.ValidAutonomy(*autonomy) {
		return fmt.Errorf("unknown autonomy %q (known: %s)", *autonomy, strings.Join(vm.AutonomyLevels, ", "))
	}
	if err := healStaleLoginWindow(&spec); err != nil {
		return err
	}
	if agent != "claude" && *provider != "" && *provider != vm.SaaS {
		return fmt.Errorf("providers are for Claude Code only; %s uses its own login", agent)
	}
	if *provider == "" {
		*provider = spec.DefaultProvider
	}
	if *provider == "" {
		*provider = vm.SaaS
	}
	if agent == "claude" {
		if *provider != vm.SaaS {
			pv, ok := spec.Providers[*provider]
			if !ok {
				return fmt.Errorf("unknown provider %q (declared: %s; or use %s)", *provider, strings.Join(providerNames(spec), ", "), vm.SaaS)
			}
			if !spec.Agents[agent].Installed {
				return fmt.Errorf("claude is not installed in this VM; run: asb install %s claude", name)
			}
			if err := providerKeyProblem(pv); err != nil {
				return fmt.Errorf("provider %s: %w", *provider, err)
			}
		} else if !spec.Agents[agent].LoggedIn {
			return fmt.Errorf("%s is not logged in; run: asb install %s %s && asb login %s %s (or use a provider from asb.yaml: asb run NAME -provider P claude)", agent, name, agent, name, agent)
		}
	} else if !spec.Agents[agent].LoggedIn {
		return fmt.Errorf("%s is not logged in; run: asb install %s %s && asb login %s %s", agent, name, agent, name, agent)
	}
	if agent == "codex" {
		if err := ensureCodexDummy(spec); err != nil {
			return err
		}
	}
	if err := ensureProxy(); err != nil {
		return err
	}
	if err := ensureCA(spec.Instance()); err != nil {
		return err
	}
	// Start in the host's current directory when it is inside a mount (it has the same path in the VM).
	workdir := ""
	if cwd, err := os.Getwd(); err == nil {
		for _, m := range spec.Mounts {
			if m.SamePath() && (cwd == m.Path || strings.HasPrefix(cwd, m.Path+string(filepath.Separator))) {
				workdir = cwd
			}
		}
	}
	if err := (&target{spec: &spec}).syncWtEnv(); err != nil {
		return err
	}
	if agent == "claude" {
		if err := syncClaudeConfig(spec); err != nil {
			return err
		}
		// Appended last: --allowedTools takes a variable number of values and would swallow a following prompt.
		agentArgs = append(agentArgs, autonomyArgsClaude(*autonomy, agentArgs)...)
		if !hasModelFlag(agentArgs) {
			agentArgs = append([]string{"--model", "sonnet"}, agentArgs...)
		}
	}
	if agent == "codex" {
		agentArgs = append(autonomyArgsCodex(*autonomy, agentArgs), agentArgs...)
	}
	if *autonomy == "full" {
		fmt.Fprintln(os.Stderr, "asb: autonomy=full: nothing asks before acting; the VM boundary (egress allow list, no credentials, no sudo) is the only guard.")
		for _, m := range spec.Mounts {
			if m.Writable {
				fmt.Fprintf(os.Stderr, "asb: note: %s is writable from the VM; review what the agent changed there (hooks, .git/config, mise.toml) before running host tools on it.\n", m.Path)
			}
		}
	}
	var script string
	switch agent {
	case "claude":
		// The environment lives in the claude-PROVIDER command, so that typing it inside the VM behaves the same.
		// asb run has already put the autonomy flags into the arguments (and honours -autonomy), so the wrapper must not add the VM's.
		script = `cd "$1" 2>/dev/null || cd "$HOME"; shift
export ASB_AUTONOMY_APPLIED=1
exec "$HOME/.local/bin/` + claudeWrapperName(*provider) + `" "$@"`
	case "codex":
		script = `cd "$1" 2>/dev/null || cd "$HOME"; shift
eval "$("$HOME/.local/bin/asb-wt-env")"
export ASB_PROJECT="$ASB_PROJECT" PATH="$HOME/.local/share/mise/shims:$PATH" CODEX_HOME="$HOME/.asb/codex" SSL_CERT_FILE="$HOME/.asb/ca.pem"
exec "$HOME/.local/bin/codex" "$@"`
	}
	// The VM name is validated to a safe character set, so it can be placed in the script text.
	script = strings.ReplaceAll(script, "$ASB_PROJECT", spec.Name)
	argv := append([]string{"bash", "-c", script, "_", workdir}, agentArgs...)
	return lima.Shell(spec.Instance(), argv...)
}

//go:embed assets/advisor.md
var advisorAgent []byte

//go:embed assets/guidance.md
var advisorGuidance []byte

//go:embed assets/handoff-skill.md
var handoffSkill []byte

//go:embed assets/hooks/noisy-bash.py
var hookNoisyBash []byte

//go:embed assets/hooks/verify-stop.py
var hookVerifyStop []byte

//go:embed assets/hooks/usage-log.py
var hookUsageLog []byte

//go:embed assets/asb-logged
var loggedScript []byte

//go:embed assets/settings-defaults.json
var settingsDefaults []byte

// hasModelFlag reports whether the caller chose a model explicitly.
func hasModelFlag(args []string) bool {
	for _, a := range args {
		if a == "--model" || strings.HasPrefix(a, "--model=") {
			return true
		}
	}
	return false
}

// syncClaudeConfig installs the shared "advisor" subagent (a stronger model the default one consults) into the VM's
// Claude config directory. It carries no model names, so it works with every provider configuration; the "opus" alias
// resolves through the provider's own settings. User edits to CLAUDE.md are kept: only one import line is ensured.
func syncClaudeConfig(spec vm.Spec) error {
	instance := spec.Instance()
	const claude = "$HOME/.asb/claude/"
	files := []struct {
		path, mode string
		body       []byte
	}{
		{claude + "agents/advisor.md", "0644", advisorAgent},
		{claude + "asb/guidance.md", "0644", advisorGuidance},
		{claude + "skills/handoff/SKILL.md", "0644", handoffSkill},
		{claude + "hooks/noisy-bash.py", "0644", hookNoisyBash},
		{claude + "hooks/verify-stop.py", "0644", hookVerifyStop},
		{claude + "hooks/usage-log.py", "0644", hookUsageLog},
		{"$HOME/.local/bin/asb-logged", "0755", loggedScript},
	}
	for _, f := range files {
		if err := putVMFile(instance, f.path, f.mode, f.body); err != nil {
			return err
		}
	}
	if _, err := lima.Exec(instance, `set -e
D="$HOME/.asb/claude"; mkdir -p "$D"
touch "$D/CLAUDE.md"; grep -qxF '@asb/guidance.md' "$D/CLAUDE.md" || printf '\n@asb/guidance.md\n' >> "$D/CLAUDE.md"`); err != nil {
		return err
	}
	// Defaults are merged into settings.json without overwriting anything that is already set.
	if _, err := lima.Pipe(instance, settingsDefaults, "python3", "-c", mergeSettingsPy); err != nil {
		return err
	}
	if err := applyClaudeSettings(spec, "~/.asb/claude/settings.json"); err != nil {
		return err
	}
	return syncProviders(spec)
}

// mergeSettingsPy reads default settings on stdin and adds whatever is missing to settings.json: scalar keys only if
// absent, lists are unioned. Existing user choices are never removed or changed.
const mergeSettingsPy = `
import json, os, sys, tempfile
p = os.path.expanduser(sys.argv[1] if len(sys.argv) > 1 else "~/.asb/claude/settings.json")
new = json.load(sys.stdin)
try:
    cur = json.load(open(p))
except FileNotFoundError:
    cur = {}
def merge(a, b):
    for k, v in b.items():
        if k not in a:
            a[k] = v
        elif isinstance(a[k], dict) and isinstance(v, dict):
            merge(a[k], v)
        elif isinstance(a[k], list) and isinstance(v, list):
            a[k] += [x for x in v if x not in a[k]]
merge(cur, new)
# A unique temporary file in the same directory: two sessions may start at the same moment.
os.makedirs(os.path.dirname(p), exist_ok=True)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p), prefix=".settings-")
with os.fdopen(fd, "w") as f:
    json.dump(cur, f, indent=2)
os.chmod(tmp, 0o644)
os.replace(tmp, p)
`

// applyClaudeSettings writes the claude_settings: of asb.yaml into a settings.json of the VM. Unlike the defaults it
// wins over what is there, so that a new VM ends up with the same settings; lists are still unioned, so the
// permissions asb itself denies cannot be removed from here.
func applyClaudeSettings(spec vm.Spec, path string) error {
	if len(spec.ClaudeSettings) == 0 {
		return nil
	}
	body, err := json.Marshal(spec.ClaudeSettings)
	if err != nil {
		return fmt.Errorf("claude_settings: %w", err)
	}
	_, err = lima.Pipe(spec.Instance(), body, "python3", "-c", overrideSettingsPy, path)
	return err
}

// overrideSettingsPy is mergeSettingsPy with the other precedence: keys given on stdin replace what is in
// settings.json (maps are merged, lists are unioned).
const overrideSettingsPy = `
import json, os, sys, tempfile
p = os.path.expanduser(sys.argv[1])
new = json.load(sys.stdin)
try:
    cur = json.load(open(p))
except FileNotFoundError:
    cur = {}
def merge(a, b):
    for k, v in b.items():
        if isinstance(a.get(k), dict) and isinstance(v, dict):
            merge(a[k], v)
        elif isinstance(a.get(k), list) and isinstance(v, list):
            a[k] += [x for x in v if x not in a[k]]
        else:
            a[k] = v
merge(cur, new)
os.makedirs(os.path.dirname(p), exist_ok=True)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p), prefix=".settings-")
with os.fdopen(fd, "w") as f:
    json.dump(cur, f, indent=2)
os.chmod(tmp, 0o644)
os.replace(tmp, p)
`

func hasAnyFlag(args []string, names ...string) bool {
	for _, a := range args {
		for _, n := range names {
			if a == n || strings.HasPrefix(a, n+"=") {
				return true
			}
		}
	}
	return false
}

// autonomyArgsClaude maps an autonomy level to Claude Code flags. These levels do not depend on the automatic
// classifier that "auto" mode uses, so they work with any provider configuration. Flags the caller gave win.
//
//	ask       Claude Code's normal prompts.
//	edits     file edits are accepted; other actions still ask.
//	auto      Claude Code's own auto mode: a classifier decides per action. Needs a provider that supports it.
//	allowlist never asks: tools on the allow list run, everything else is denied and reported to the agent. The list is
//	          sized so that ordinary development work does not stall; the VM, not this list, is the security boundary.
//	          What stays off it on purpose: rm, and whatever leaves the VM (git push, network writes).
//	full      everything runs without asking (whether deny rules still apply must be verified on the installed version).
func autonomyArgsClaude(level string, user []string) []string {
	if hasAnyFlag(user, "--permission-mode", "--dangerously-skip-permissions", "--allowedTools", "--allowed-tools") {
		return nil
	}
	switch level {
	case "edits":
		return []string{"--permission-mode", "acceptEdits"}
	case "allowlist":
		return []string{"--permission-mode", "dontAsk", "--allowedTools", loggedAllow() + " " +
			"Read Edit Write Glob Grep Bash(mise install:*) Bash(mise ls:*) Bash(mise run:*) Bash(ast-grep:*) Bash(rg:*) Bash(fd:*) Bash(jq:*) " +
			"Bash(git add:*) Bash(git commit:*) Bash(git status:*) Bash(git diff:*) Bash(git log:*) Bash(git show:*) " +
			"Bash(docker:*) Bash(ls:*) Bash(cat:*) Bash(head:*) Bash(tail:*) Bash(sed:*) Bash(wc:*) Bash(mkdir:*) Bash(tree:*) " +
			"Bash(grep:*) Bash(find:*) Bash(git branch:*) Bash(git switch:*) Bash(git checkout:*) Bash(git stash:*) " +
			"Bash(pwd:*) Bash(cd:*) Bash(echo:*) Bash(printf:*) Bash(sort:*) Bash(uniq:*) Bash(cut:*) Bash(tr:*) Bash(diff:*) " +
			"Bash(stat:*) Bash(file:*) Bash(du:*) Bash(df:*) Bash(which:*) Bash(basename:*) Bash(dirname:*) Bash(realpath:*) " +
			"Bash(date:*) Bash(test:*) Bash(true:*) Bash(touch:*) Bash(cp:*) Bash(mv:*)"}
	case "auto":
		return []string{"--permission-mode", "auto"}
	case "full":
		return []string{"--permission-mode", "bypassPermissions"}
	}
	return nil
}

// autonomyArgsCodex maps an autonomy level to Codex flags. Codex's own sandbox (bubblewrap) cannot start in the VM,
// because the VM does not allow unprivileged user namespaces, so every level runs without it and the VM is the
// boundary. Codex has no allow list and no classifier: edits, allowlist and auto therefore fall back to asking.
func autonomyArgsCodex(level string, user []string) []string {
	if hasAnyFlag(user, "-a", "--ask-for-approval", "-s", "--sandbox", "--dangerously-bypass-approvals-and-sandbox", "--approve-for-me") {
		return nil
	}
	if level == "full" {
		return []string{"--dangerously-bypass-approvals-and-sandbox"}
	}
	return []string{"-s", "danger-full-access", "-a", "on-request"}
}

// loggedTools are the build and test commands the noisy-command hook sends through asb-logged. They are allowed in
// that wrapped form only: allowing "asb-logged" itself would let any command, including one a deny rule names, pass.
var loggedTools = []string{"mvn", "mvnw", "./mvnw", "gradle", "gradlew", "./gradlew", "npm test", "npm run", "npm ci",
	"npm install", "pnpm test", "pnpm run", "pnpm install", "pnpm build", "yarn test", "yarn build", "yarn install",
	"pytest", "python -m pytest", "python3 -m pytest", "go test", "go build", "go vet", "cargo test", "cargo build",
	"cargo clippy", "docker build", "docker compose build", "make", "ctest", "dotnet test", "dotnet build"}

func loggedAllow() string {
	var b []string
	for _, t := range loggedTools {
		b = append(b, "Bash(asb-logged -- "+t+":*)")
	}
	return strings.Join(b, " ")
}

// ensureCodexDummy puts a dummy auth.json back into the VM when it is missing. `codex login` removes the existing
// auth.json before it starts, so an `asb login` that was interrupted leaves the VM without one although the real
// credentials are safe in the keeper; the client would then show its sign-in menu.
func ensureCodexDummy(spec vm.Spec) error {
	out, err := lima.Exec(spec.Instance(), `test -s "$HOME/.asb/codex/auth.json" && echo yes || echo no`)
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) == "yes" {
		return nil
	}
	real, err := os.ReadFile(keeper.CodexAuth(spec.Name))
	if err != nil {
		return fmt.Errorf("the VM has no Codex credentials and the keeper has none either; run: asb login %s codex", spec.Name)
	}
	dummy, dummyTok, _, err := keeper.CodexDummy(real)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "asb: restoring the dummy Codex credentials in the VM (they were removed, probably by an interrupted login)")
	if err := keeper.Write(keeper.DummyCodex(spec.Name), []byte(dummyTok)); err != nil {
		return err
	}
	if _, err := lima.Pipe(spec.Instance(), dummy, "bash", "-c", `umask 077; mkdir -p "$HOME/.asb/codex" && cat > "$HOME/.asb/codex/auth.json"`); err != nil {
		return err
	}
	return applyProfile(spec)
}

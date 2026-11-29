package main

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"gopkg.in/yaml.v3"

	"github.com/wadahiro/agent-sandbox/internal/lima"
	"github.com/wadahiro/agent-sandbox/internal/vm"
	"github.com/wadahiro/agent-sandbox/internal/wt"
)

// edgeImage is the router that holds ports 80 and 443 in the VM. It has no Docker socket: its routes are files that
// asb writes (TLS passthrough by SNI, plus Host routing on 80), so a worktree cannot influence it.
const edgeImage = "traefik:v3.6"

const dockerEnv = `export DOCKER_HOST="unix:///run/user/$(id -u)/docker.sock"` + "\n"

//go:embed assets/asb-wt-env
var wtEnvScript []byte

// wtConfig is the optional .asb/worktree.yaml of a project.
type wtConfig struct {
	ComposeFiles []string `yaml:"compose_files"` // relative to the worktree; default: the usual compose file and its override
	Entry        string   `yaml:"entry"`         // service that answers on 80/443; default: the one publishing 443, else 80
	Init         string   `yaml:"init"`          // script run in the worktree before compose up (must be idempotent)
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func cmdWt(args []string) error {
	fs := flag.NewFlagSet("wt", flag.ExitOnError)
	name, rest, err := needName(fs, args)
	if err != nil || len(rest) == 0 {
		return fmt.Errorf("usage: asb wt NAME new|up|stop|rm|ls|sync [args]")
	}
	sub, rest := rest[0], rest[1:]
	spec, err := runningSpec(name)
	if err != nil {
		return err
	}
	switch sub {
	case "new":
		return wtNew(spec, rest)
	case "up":
		return wtUp(spec, rest)
	case "stop":
		return wtStop(spec, rest)
	case "rm":
		return wtRm(spec, rest)
	case "ls":
		return wtLs(spec)
	case "sync":
		return syncEdge(spec)
	}
	return fmt.Errorf("unknown wt command %q (new, up, stop, rm, ls, sync)", sub)
}

// repoRoot returns the main checkout of the repository that cwd belongs to, resolved inside the VM (git never runs on
// the host for this), and insists that it lies under a writable mount.
func repoRoot(spec vm.Spec, cwd string) (string, error) {
	out, err := lima.Exec(spec.Instance(), "cd "+shq(cwd)+` && git rev-parse --path-format=absolute --git-common-dir`)
	if err != nil {
		return "", fmt.Errorf("%s is not inside a git repository in the VM: %s", cwd, strings.TrimSpace(out))
	}
	root := filepath.Dir(strings.TrimSpace(out)) // .../repo/.git -> .../repo
	ok := false
	for _, m := range spec.Mounts {
		if m.Writable && (root == m.Path || strings.HasPrefix(root, m.Path+string(filepath.Separator))) {
			ok = true
		}
	}
	if !ok {
		return "", fmt.Errorf("%s is not under a writable mount of this VM; worktrees are created inside the repository, so the repository must be mounted read-write (asb up -mount)", root)
	}
	return root, nil
}

func loadWtConfig(root string) (wtConfig, error) {
	var c wtConfig
	b, err := os.ReadFile(filepath.Join(root, ".asb", "worktree.yaml"))
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := yaml.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf(".asb/worktree.yaml: %w", err)
	}
	return c, nil
}

// composeExports is the environment under which compose must run for this worktree (absolute paths throughout).
func composeExports(env wt.Env, files []string, dotEnv bool, dir string) string {
	abs := make([]string, len(files))
	for i, f := range files {
		abs[i] = filepath.Join(dir, f)
	}
	envFiles := filepath.Join(dir, ".data", "worktree.env")
	if dotEnv {
		envFiles = filepath.Join(dir, ".env") + "," + envFiles
	}
	return fmt.Sprintf("export COMPOSE_PROJECT_NAME=%s WT_NAME=%s WT_DOMAIN=%s COMPOSE_FILE=%s COMPOSE_ENV_FILES=%s\n",
		shq(env.Project), shq(env.Name), shq(env.Domain), shq(strings.Join(abs, ":")), shq(envFiles))
}

func wtNew(spec vm.Spec, args []string) error {
	fs := flag.NewFlagSet("wt new", flag.ExitOnError)
	base := fs.String("from", "", "start the new branch from this ref (default: the current HEAD)")
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		defer fs.Parse(args[1:])
	}
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return fmt.Errorf("usage: asb wt NAME new BRANCH [-from REF]   (run it inside the repository)")
	}
	branch := args[0]
	fs.Parse(args[1:])
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	root, err := repoRoot(spec, cwd)
	if err != nil {
		return err
	}
	env, err := wt.NewEnv(filepath.Base(root), branch)
	if err != nil {
		return err
	}
	dir := filepath.Join(root, ".worktrees", env.Name)
	cfg, err := loadWtConfig(root)
	if err != nil {
		return err
	}
	if _, err := os.Stat(dir); err == nil {
		return fmt.Errorf("%s already exists (names are normalized, so %q and another branch may collide); use: asb wt %s up %s", dir, env.Name, spec.Name, env.Name)
	}

	fmt.Printf("creating worktree %s (branch %s) ...\n", env.Name, branch)
	script := dockerEnv + fmt.Sprintf(`set -e
cd %[1]s
git check-ref-format --branch %[2]s >/dev/null
EXC=$(git rev-parse --path-format=absolute --git-path info/exclude); mkdir -p "$(dirname "$EXC")"
for p in /.worktrees/ /.data/; do grep -qxF "$p" "$EXC" 2>/dev/null || echo "$p" >> "$EXC"; done
if git show-ref --verify --quiet refs/heads/%[2]s; then git worktree add %[3]s %[2]s
else git worktree add -b %[2]s %[3]s%[4]s; fi
mkdir -p %[3]s/.data
`, shq(root), shq(branch), shq(dir), baseArg(*base))
	if out, err := lima.Exec(spec.Instance(), script); err != nil {
		return fmt.Errorf("git worktree add failed: %w\n%s", err, out)
	}
	if _, err := lima.Pipe(spec.Instance(), []byte(env.File()), "bash", "-c", "cat > "+shq(filepath.Join(dir, ".data", "worktree.env"))); err != nil {
		return err
	}
	if err := wtBringUp(spec, env, dir, cfg); err != nil {
		return fmt.Errorf("%w\n(the worktree exists at %s; fix the problem and run: asb wt %s up %s)", err, dir, spec.Name, env.Name)
	}
	fmt.Printf("worktree %s is up: https://app.%s/ (any host name under %s)\n  directory: %s\n", env.Name, env.Domain, env.Domain, dir)
	return nil
}

// wtBringUp runs init, derives the compose override, starts the project, registers it with the edge router and syncs.
func wtBringUp(spec vm.Spec, env wt.Env, dir string, cfg wtConfig) error {
	inst := spec.Instance()
	if err := syncWtEnv(inst); err != nil {
		return err
	}
	exists := func(f string) bool {
		out, _ := lima.Exec(inst, "test -f "+shq(filepath.Join(dir, f))+" && echo y")
		return strings.TrimSpace(out) == "y"
	}
	files := wt.ComposeFiles(cfg.ComposeFiles, exists)
	if len(files) == 0 {
		return fmt.Errorf("no compose file found in the worktree (set compose_files in .asb/worktree.yaml)")
	}
	dotEnv := exists(".env")
	pre := dockerEnv + composeExports(env, files, dotEnv, dir) + "cd " + shq(dir) + "\n"
	if cfg.Init != "" {
		fmt.Println("running the project's init script ...")
		if out, err := lima.Exec(inst, pre+"set -e\n"+shq("./"+strings.TrimPrefix(cfg.Init, "./"))); err != nil {
			return fmt.Errorf("init script failed: %w\n%s", err, tailLines(out, 30))
		}
	}
	// Ports are read from the project as it is configured for this worktree, before our override exists.
	js, err := lima.Exec(inst, pre+"docker compose config --format json")
	if err != nil {
		return fmt.Errorf("docker compose config failed: %w\n%s", err, tailLines(js, 30))
	}
	ports, err := wt.ComposeConfig([]byte(js))
	if err != nil {
		return err
	}
	entry, err := wt.FindEntry(ports, cfg.Entry)
	if err != nil {
		return err
	}
	for svc, ps := range ports {
		for _, p := range ps {
			if p.Published != 80 && p.Published != 443 {
				fmt.Printf("note: %s no longer publishes host port %d (worktrees would collide); reach it from inside the VM or through the edge\n", svc, p.Published)
			}
		}
	}
	allFiles := append(append([]string{}, files...), ".data/compose.asb.yaml")
	if _, err := lima.Pipe(inst, []byte(wt.Override(ports)), "bash", "-c", "cat > "+shq(filepath.Join(dir, ".data", "compose.asb.yaml"))); err != nil {
		return err
	}
	var abs []string
	for _, f := range allFiles {
		abs = append(abs, filepath.Join(dir, f))
	}
	if _, err := lima.Pipe(inst, []byte(strings.Join(abs, "\n")+"\n"), "bash", "-c", "cat > "+shq(filepath.Join(dir, ".data", "compose.files"))); err != nil {
		return err
	}
	pre = dockerEnv + composeExports(env, allFiles, dotEnv, dir) + "cd " + shq(dir) + "\n"
	fmt.Println("starting the project ...")
	if out, err := lima.Exec(inst, pre+"docker compose up -d"); err != nil {
		return fmt.Errorf("docker compose up failed: %w\n%s", err, tailLines(out, 40))
	}
	// The entry container's real name and networks are asked of docker, never assembled.
	out, err := lima.Exec(inst, pre+fmt.Sprintf(`id=$(docker compose ps -q %s | head -1); [ -n "$id" ] || { echo "entry service %s is not running" >&2; exit 1; }
docker inspect --format '{{.Name}} {{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$id"`, shq(entry.Service), entry.Service))
	if err != nil {
		return fmt.Errorf("finding the entry container: %w\n%s", err, out)
	}
	f := strings.Fields(out)
	if len(f) < 2 {
		return fmt.Errorf("unexpected docker inspect output %q", out)
	}
	reg := wt.Registration{Project: env.Project, Name: env.Name, Domain: env.Domain, Dir: dir,
		Container: strings.TrimPrefix(f[0], "/"), Networks: f[1:], HTTPS: entry.HTTPS, HTTP: entry.HTTP}
	rb, _ := json.Marshal(reg)
	if _, err := lima.Pipe(inst, append(rb, '\n'), "bash", "-c", `mkdir -p "$HOME/.asb/wt" && cat > "$HOME/.asb/wt/`+env.Project+`.json"`); err != nil {
		return err
	}
	return syncEdge(spec)
}

func tailLines(s string, n int) string {
	l := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

// wtTarget resolves the worktree named on the command line (or the one containing the current directory).
func wtTarget(spec vm.Spec, args []string) (wt.Env, string, wtConfig, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return wt.Env{}, "", wtConfig{}, err
	}
	root, err := repoRoot(spec, cwd)
	if err != nil {
		return wt.Env{}, "", wtConfig{}, err
	}
	name := ""
	if len(args) > 0 {
		name = args[0]
	} else if rel, err := filepath.Rel(filepath.Join(root, ".worktrees"), cwd); err == nil && !strings.HasPrefix(rel, "..") {
		name = strings.Split(rel, string(filepath.Separator))[0]
	}
	if name == "" {
		return wt.Env{}, "", wtConfig{}, fmt.Errorf("name the worktree (or run this inside it)")
	}
	env, err := wt.NewEnv(filepath.Base(root), name)
	if err != nil {
		return wt.Env{}, "", wtConfig{}, err
	}
	dir := filepath.Join(root, ".worktrees", env.Name)
	if _, err := os.Stat(dir); err != nil {
		return wt.Env{}, "", wtConfig{}, fmt.Errorf("no worktree %q at %s", env.Name, dir)
	}
	cfg, err := loadWtConfig(root)
	return env, dir, cfg, err
}

func wtUp(spec vm.Spec, args []string) error {
	env, dir, cfg, err := wtTarget(spec, args)
	if err != nil {
		return err
	}
	if err := wtBringUp(spec, env, dir, cfg); err != nil {
		return err
	}
	fmt.Printf("worktree %s is up: https://app.%s/\n", env.Name, env.Domain)
	return nil
}

func wtStop(spec vm.Spec, args []string) error {
	env, dir, _, err := wtTarget(spec, args)
	if err != nil {
		return err
	}
	out, err := lima.Exec(spec.Instance(), dockerEnv+"cd "+shq(dir)+` && export COMPOSE_PROJECT_NAME=`+shq(env.Project)+
		` COMPOSE_FILE="$(paste -sd: .data/compose.files)" COMPOSE_ENV_FILES=`+shq(filepath.Join(dir, ".data", "worktree.env"))+" && docker compose stop")
	if err != nil {
		return fmt.Errorf("%w\n%s", err, tailLines(out, 20))
	}
	fmt.Printf("worktree %s stopped (its data is kept; start it with: asb wt %s up %s)\n", env.Name, spec.Name, env.Name)
	return nil
}

func wtRm(spec vm.Spec, args []string) error {
	fs := flag.NewFlagSet("wt rm", flag.ExitOnError)
	yes := fs.Bool("y", false, "do not ask for confirmation")
	force := fs.Bool("f", false, "remove the worktree even with uncommitted changes")
	var names []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		names = append(names, a)
	}
	fs.Parse(flagsOnly(args))
	env, dir, _, err := wtTarget(spec, names)
	if err != nil {
		return err
	}
	if !*yes {
		fmt.Printf("Remove worktree %q: stop its containers, DELETE its volumes and remove %s? [y/N] ", env.Name, dir)
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			return fmt.Errorf("aborted")
		}
	}
	inst := spec.Instance()
	// Unregister first and sync, so the edge router lets go of the project's networks before they are removed.
	if _, err := lima.Exec(inst, `rm -f "$HOME/.asb/wt/`+env.Project+`.json"`); err != nil {
		return err
	}
	if err := syncEdge(spec); err != nil {
		return err
	}
	down := dockerEnv + "cd " + shq(dir) + ` && export COMPOSE_PROJECT_NAME=` + shq(env.Project) +
		` COMPOSE_FILE="$(paste -sd: .data/compose.files 2>/dev/null)" COMPOSE_ENV_FILES=` + shq(filepath.Join(dir, ".data", "worktree.env")) +
		"\n[ -n \"$COMPOSE_FILE\" ] && docker compose down -v --remove-orphans || true\n"
	if out, err := lima.Exec(inst, down); err != nil {
		return fmt.Errorf("docker compose down failed: %w\n%s", err, tailLines(out, 20))
	}
	rm := "git -C " + shq(filepath.Dir(filepath.Dir(dir))) + " worktree remove "
	if *force {
		rm += "--force "
	}
	if out, err := lima.Exec(inst, rm+shq(dir)); err != nil {
		return fmt.Errorf("the containers are gone but git refused to remove the worktree (uncommitted changes? use -f): %w\n%s", err, tailLines(out, 10))
	}
	fmt.Printf("worktree %s removed (the branch is kept)\n", env.Name)
	return nil
}

// flagsOnly keeps just the flags of args (flag parsing stops at the first non-flag).
func flagsOnly(args []string) []string {
	var out []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	return out
}

func readRegistrations(spec vm.Spec) ([]wt.Registration, error) {
	out, err := lima.Exec(spec.Instance(), `cat "$HOME"/.asb/wt/*.json 2>/dev/null || true`)
	if err != nil {
		return nil, err
	}
	var regs []wt.Registration
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		var r wt.Registration
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			return nil, fmt.Errorf("a worktree registration in the VM is corrupt: %w", err)
		}
		regs = append(regs, r)
	}
	sort.Slice(regs, func(i, j int) bool { return regs[i].Project < regs[j].Project })
	return regs, nil
}

func wtLs(spec vm.Spec) error {
	regs, err := readRegistrations(spec)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tDOMAIN\tCONTAINERS\tDIR")
	for _, r := range regs {
		out, _ := lima.Exec(spec.Instance(), dockerEnv+`docker ps -q --filter label=com.docker.compose.project=`+shq(r.Project)+` | wc -l`)
		fmt.Fprintf(tw, "%s\t%s\t%s running\t%s\n", r.Name, r.Domain, strings.TrimSpace(out), r.Dir)
	}
	return tw.Flush()
}

// syncEdge makes the edge router match the registered worktrees: it creates the router if needed, writes one dynamic
// file per worktree, attaches the router to exactly their networks and removes whatever is no longer registered.
func syncEdge(spec vm.Spec) error {
	regs, err := readRegistrations(spec)
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString(dockerEnv)
	b.WriteString(`set -e
E="$HOME/.asb/edge"; mkdir -p "$E/dynamic"
if ! docker inspect asb-edge >/dev/null 2>&1; then
  docker run -d --name asb-edge --restart unless-stopped -p 80:80 -p 443:443 -v "$E/dynamic:/dynamic:ro" ` + edgeImage + ` \
    --providers.file.directory=/dynamic --providers.file.watch=true \
    --entrypoints.web.address=:80 --entrypoints.websecure.address=:443 --log.level=INFO >/dev/null
fi
docker start asb-edge >/dev/null 2>&1 || true
rm -f "$E"/dynamic/*.yaml
`)
	want := map[string]bool{}
	for _, r := range regs {
		fmt.Fprintf(&b, "cat > \"$E/dynamic/%s.yaml\" <<'ASB_EDGE_EOF'\n%sASB_EDGE_EOF\n", r.Project, wt.EdgeDynamic(r))
		for _, n := range r.Networks {
			want[n] = true
		}
	}
	var nets []string
	for n := range want {
		nets = append(nets, shq(n))
	}
	sort.Strings(nets)
	fmt.Fprintf(&b, `WANT=" %s "
for n in $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' asb-edge); do
  case "$n" in bridge|host|none) continue;; esac
  case "$WANT" in *" '$n' "*) ;; *) docker network disconnect "$n" asb-edge >/dev/null 2>&1 || true;; esac
done
for n in %s; do docker network connect "$n" asb-edge >/dev/null 2>&1 || true; done
`, strings.Join(nets, " "), strings.Join(nets, " "))
	if out, err := lima.Exec(spec.Instance(), b.String()); err != nil {
		return fmt.Errorf("syncing the edge router: %w\n%s", err, tailLines(out, 20))
	}
	return nil
}

// syncWtEnv installs the helper that points docker compose at the worktree of the current directory, and hooks it into
// interactive shells so that "cd" into another worktree switches the project.
func syncWtEnv(instance string) error {
	_, err := lima.Pipe(instance, wtEnvScript, "bash", "-c", `mkdir -p "$HOME/.local/bin" && cat > "$HOME/.local/bin/asb-wt-env" && chmod 0755 "$HOME/.local/bin/asb-wt-env"
grep -q 'asb-wt-env' "$HOME/.bashrc" 2>/dev/null || cat >> "$HOME/.bashrc" <<'ASB_RC'
# asb: follow the worktree of the current directory for docker compose
case $- in *i*) __asb_wt() { eval "$("$HOME/.local/bin/asb-wt-env" 2>/dev/null)"; }; PROMPT_COMMAND="__asb_wt${PROMPT_COMMAND:+;$PROMPT_COMMAND}";; esac
ASB_RC`)
	return err
}

func baseArg(base string) string {
	if base == "" {
		return ""
	}
	return " " + shq(base)
}

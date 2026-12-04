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

	"github.com/wadahiro/agent-sandbox/internal/wt"
)

//go:embed assets/asb-wt-env
var wtEnvScript []byte

// wtConfig is the optional .asb/worktree.yaml of a project.
type wtConfig struct {
	ComposeFiles []string `yaml:"compose_files"` // relative to the worktree; default: the usual compose file and its override
	Entry        string   `yaml:"entry"`         // service that answers on 80/443; default: the one publishing 443, else 80
	Init         string   `yaml:"init"`          // script run in the worktree before compose up (must be idempotent)
	// Domain is the base of the worktree's host names: <name>.<domain>. Default: <repo>.localhost. Must end in .localhost.
	Domain   string   `yaml:"domain"`
	EnvFiles []string `yaml:"env_files"` // relative to the worktree; default: the .env beside the first compose file
	// Env are variables for this worktree's compose project, after the env files, for example SSO_FQDN: sso.${WT_DOMAIN}.
	// ${WT_NAME}, ${WT_DOMAIN} and ${COMPOSE_PROJECT_NAME} are expanded.
	Env map[string]string `yaml:"env"`
}

// composeConfigScript prints the project's configuration as JSON on stdout. Compose reports unset variables and the
// like as warnings on stderr, and Exec returns both streams in one string, so stderr is kept apart and shown only
// when the command fails.
const composeConfigScript = `e=$(mktemp); trap 'rm -f "$e"' EXIT
docker compose config --format json 2>"$e" || { cat "$e" >&2; exit 1; }
`

// composeEnvFilesShell is shell code, to run in a worktree's directory, that sets COMPOSE_ENV_FILES the way
// "asb wt new" did: the list it saved, or for worktrees made by older versions only the worktree's own file.
const composeEnvFilesShell = `if [ -f .data/compose.env-files ]; then COMPOSE_ENV_FILES="$(paste -sd, .data/compose.env-files)"; else COMPOSE_ENV_FILES="$PWD/.data/worktree.env"; fi; export COMPOSE_ENV_FILES
`

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func cmdWt(args []string) error {
	t, rest, err := resolveTarget(args)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		return fmt.Errorf("usage: asb wt [-vm NAME] new|stop|rm|ls|sync [args]")
	}
	sub, rest := rest[0], rest[1:]
	if err := t.ensureStateDirs(); err != nil {
		return err
	}
	switch sub {
	case "new":
		return wtNew(t, rest)
	case "stop":
		return wtStop(t, rest)
	case "rm":
		return wtRm(t, rest)
	case "ls":
		return wtLs(t)
	case "sync":
		return syncEdge(t)
	}
	return fmt.Errorf("unknown wt command %q (new, stop, rm, ls, sync)", sub)
}

// repoRoot returns the main checkout of the repository that cwd belongs to, resolved inside the VM (git never runs on
// the host for this), and insists that it lies under a writable mount.
func repoRoot(t *target, cwd string) (string, error) {
	out, err := t.Exec("cd " + shq(cwd) + ` && git rev-parse --path-format=absolute --git-common-dir`)
	if err != nil {
		return "", fmt.Errorf("%s is not inside a git repository in the VM: %s", cwd, strings.TrimSpace(out))
	}
	root := filepath.Dir(strings.TrimSpace(out)) // .../repo/.git -> .../repo
	if !t.isVM() {
		return root, nil
	}
	ok := false
	for _, m := range t.spec.Mounts {
		if m.Writable && m.SamePath() && (root == m.Path || strings.HasPrefix(root, m.Path+string(filepath.Separator))) {
			ok = true
		}
	}
	if !ok {
		return "", fmt.Errorf("%s is not under a writable mount of this VM; worktrees are created inside the repository, so the repository must be mounted read-write (asb up -mount)", root)
	}
	return root, nil
}

// loadWtConfig reads .asb/worktree.yaml from the first directory that has one. The worktree's own copy comes first:
// a file committed on the branch that adapts the project to worktrees must work before it is merged into the branch
// the main checkout is on. The main checkout's copy is the fallback for worktrees whose branch predates the file.
func loadWtConfig(dirs ...string) (wtConfig, error) {
	var c wtConfig
	for _, d := range dirs {
		b, err := os.ReadFile(filepath.Join(d, ".asb", "worktree.yaml"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return c, err
		}
		if err := yaml.Unmarshal(b, &c); err != nil {
			return c, fmt.Errorf("%s: %w", filepath.Join(d, ".asb", "worktree.yaml"), err)
		}
		return c, nil
	}
	return c, nil
}

// composeExports is the environment under which compose must run for this worktree (absolute paths throughout).
func composeExports(env wt.Env, files, envFiles []string, dir string) string {
	abs := make([]string, len(files))
	for i, f := range files {
		abs[i] = filepath.Join(dir, f)
	}
	return fmt.Sprintf("export COMPOSE_PROJECT_NAME=%s WT_NAME=%s WT_DOMAIN=%s COMPOSE_FILE=%s COMPOSE_ENV_FILES=%s\n",
		shq(env.Project), shq(env.Name), shq(env.Domain), shq(strings.Join(abs, ":")), shq(strings.Join(envFiles, ",")))
}

// composeEnvFiles returns the absolute env files for a worktree in precedence order, the worktree's own file last.
func composeEnvFiles(dir string, rel []string) []string {
	out := make([]string, 0, len(rel)+1)
	for _, f := range rel {
		out = append(out, filepath.Join(dir, f))
	}
	return append(out, filepath.Join(dir, ".data", "worktree.env"))
}

func wtNew(t *target, args []string) error {
	fs := flag.NewFlagSet("wt new", flag.ExitOnError)
	base := fs.String("from", "", "start the new branch from this ref (default: the current HEAD)")
	alias := fs.String("alias", "", "first label of the worktree's host names, instead of its name (the directory and compose project keep the name)")
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		defer fs.Parse(args[1:])
	}
	if len(args) == 0 { // inside a worktree: prepare it again
		env, dir, cfg, err := wtTarget(t, nil)
		if err != nil {
			return fmt.Errorf("usage: asb wt new [BRANCH] [-alias ALIAS] [-from REF]   (BRANCH may be left out inside a worktree)\n%w", err)
		}
		if err := wtPrepareIn(t, env, dir, cfg); err != nil {
			return err
		}
		wtPrepared(env, dir)
		return nil
	}
	if strings.HasPrefix(args[0], "-") {
		return fmt.Errorf("usage: asb wt new [BRANCH] [-alias ALIAS] [-from REF]   (BRANCH may be left out inside a worktree)")
	}
	branch := args[0]
	fs.Parse(args[1:])
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	root, err := repoRoot(t, cwd)
	if err != nil {
		return err
	}
	name := branch
	if _, err := wt.NewEnv(filepath.Base(root), name, "", *alias); err != nil { // refuse a bad alias before anything is created
		return err
	}
	wname, err := wt.Sanitize(name)
	if err != nil {
		return fmt.Errorf("worktree name: %w", err)
	}
	dir := filepath.Join(root, ".worktrees", wname)
	_, statErr := os.Stat(dir)
	existing := statErr == nil // running it again prepares the worktree again, so one command does both
	if existing {
		fmt.Printf("worktree %s exists; preparing it again ...\n", wname)
	} else {
		fmt.Printf("creating worktree %s (branch %s) ...\n", wname, branch)
		if err := wtCreate(t, root, dir, branch, *base); err != nil {
			return err
		}
	}
	// The names come after the worktree exists: the domain may be set by the branch's own .asb/worktree.yaml.
	cfg, err := loadWtConfig(dir, root)
	if err != nil {
		return err
	}
	if *alias != "" {
		if _, err := t.Pipe([]byte(*alias+"\n"), "bash", "-c", "cat > "+shq(filepath.Join(dir, ".data", "alias"))); err != nil {
			return err
		}
	} else if existing {
		out, _ := t.Exec("cat " + shq(filepath.Join(dir, ".data", "alias")) + " 2>/dev/null || true")
		*alias = strings.TrimSpace(out)
	}
	env, err := wt.NewEnv(filepath.Base(root), name, cfg.Domain, *alias)
	if err != nil {
		return fmt.Errorf("%w\n(the worktree exists at %s)", err, dir)
	}
	if err := wtPrepareIn(t, env, dir, cfg); err != nil {
		return fmt.Errorf("%w\n(the worktree exists at %s; fix the problem and run again: asb wt %snew %s)", err, dir, t.hint(), branch)
	}
	wtPrepared(env, dir)
	return nil
}

func wtCreate(t *target, root, dir, branch, base string) error {
	script := t.pre() + fmt.Sprintf(`set -e
cd %[1]s
git check-ref-format --branch %[2]s >/dev/null
EXC=$(git rev-parse --path-format=absolute --git-path info/exclude); mkdir -p "$(dirname "$EXC")"
for p in /.worktrees/ /.data/; do grep -qxF "$p" "$EXC" 2>/dev/null || echo "$p" >> "$EXC"; done
if git show-ref --verify --quiet refs/heads/%[2]s; then git worktree add %[3]s %[2]s
else git worktree add -b %[2]s %[3]s%[4]s; fi
mkdir -p %[3]s/.data
`, shq(root), shq(branch), shq(dir), baseArg(base))
	if out, err := t.Exec(script); err != nil {
		return fmt.Errorf("git worktree add failed: %w\n%s", err, out)
	}
	return nil
}

// wtPrepareIn runs init, derives the compose override and registers the worktree with the edge router. It does not
// start the project: the user does, with plain docker compose, once what the images need (a build, say) is there. The
// route is resolved from the running entry container, so it appears when that container starts.
func wtPrepareIn(t *target, env wt.Env, dir string, cfg wtConfig) error {
	if err := t.syncWtEnv(); err != nil {
		return err
	}
	// Rewritten on every start: the project may have changed its variables since the worktree was created. It is
	// replaced in one rename because asb-wt-env reads it at every prompt.
	body, err := env.FileWith(cfg.Env)
	if err != nil {
		return fmt.Errorf(".asb/worktree.yaml: %w", err)
	}
	wenv := shq(filepath.Join(dir, ".data", "worktree.env"))
	if _, err := t.Pipe([]byte(body), "bash", "-c", "cat > "+wenv+".tmp && mv -f "+wenv+".tmp "+wenv); err != nil {
		return err
	}
	exists := func(f string) bool {
		out, _ := t.Exec("test -f " + shq(filepath.Join(dir, f)) + " && echo y")
		return strings.TrimSpace(out) == "y"
	}
	files := wt.ComposeFiles(cfg.ComposeFiles, exists)
	if len(files) == 0 {
		return fmt.Errorf("no compose file found in the worktree (set compose_files in .asb/worktree.yaml)")
	}
	envFiles := composeEnvFiles(dir, wt.EnvFiles(cfg.EnvFiles, files, exists))
	// Saved so that wt stop, wt rm and asb-wt-env (plain "docker compose" typed in the worktree) read the same files.
	if _, err := t.Pipe([]byte(strings.Join(envFiles, "\n")+"\n"), "bash", "-c", "cat > "+shq(filepath.Join(dir, ".data", "compose.env-files"))); err != nil {
		return err
	}
	pre := t.pre() + composeExports(env, files, envFiles, dir) + "cd " + shq(dir) + "\n"
	if cfg.Init != "" {
		fmt.Println("running the project's init script ...")
		if out, err := t.Exec(pre + "set -e\n" + shq("./"+strings.TrimPrefix(cfg.Init, "./"))); err != nil {
			return fmt.Errorf("init script failed: %w\n%s", err, tailLines(out, 30))
		}
	}
	// Ports are read from the project as it is configured for this worktree, before our override exists.
	js, err := t.Exec(pre + composeConfigScript)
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
	if _, err := t.Pipe([]byte(wt.Override(ports)), "bash", "-c", "cat > "+shq(filepath.Join(dir, ".data", "compose.asb.yaml"))); err != nil {
		return err
	}
	var abs []string
	for _, f := range allFiles {
		abs = append(abs, filepath.Join(dir, f))
	}
	if _, err := t.Pipe([]byte(strings.Join(abs, "\n")+"\n"), "bash", "-c", "cat > "+shq(filepath.Join(dir, ".data", "compose.files"))); err != nil {
		return err
	}
	// The entry container's real name and networks are asked of docker when the router is synced, never assembled.
	reg := wt.Registration{Project: env.Project, Name: env.Name, Domain: env.Domain, Dir: dir,
		Service: entry.Service, HTTPS: entry.HTTPS, HTTP: entry.HTTP}
	if regs, err := readRegistrations(t); err == nil {
		for _, o := range regs {
			if o.Domain == env.Domain && o.Project != env.Project {
				return fmt.Errorf("the host names %s are already used by worktree %s; choose another alias (asb wt new -alias) or domain", env.Domain, o.Name)
			}
		}
	}
	rb, _ := json.Marshal(reg)
	if err := os.WriteFile(filepath.Join(t.stateDir(), "wt", env.Project+".json"), append(rb, '\n'), 0o600); err != nil {
		return err
	}
	return syncEdge(t)
}

func tailLines(s string, n int) string {
	l := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

// wtTarget resolves the worktree named on the command line (or the one containing the current directory).
func wtTarget(t *target, args []string) (wt.Env, string, wtConfig, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return wt.Env{}, "", wtConfig{}, err
	}
	root, err := repoRoot(t, cwd)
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
	wname, err := wt.Sanitize(name)
	if err != nil {
		return wt.Env{}, "", wtConfig{}, fmt.Errorf("worktree name: %w", err)
	}
	dir := filepath.Join(root, ".worktrees", wname)
	if _, err := os.Stat(dir); err != nil {
		return wt.Env{}, "", wtConfig{}, fmt.Errorf("no worktree %q at %s", wname, dir)
	}
	cfg, err := loadWtConfig(dir, root)
	if err != nil {
		return wt.Env{}, "", wtConfig{}, err
	}
	out, _ := t.Exec("cat " + shq(filepath.Join(dir, ".data", "alias")) + " 2>/dev/null || true")
	env, err := wt.NewEnv(filepath.Base(root), wname, cfg.Domain, strings.TrimSpace(out))
	return env, dir, cfg, err
}

func wtPrepared(env wt.Env, dir string) {
	fmt.Printf("worktree %s is prepared (nothing was started).\n  directory: %s\n  start it with plain docker compose inside that directory (for example: docker compose up -d --build);\n  it is then reached at https://app.%s/ (any host name under %s)\n", env.Name, dir, env.Domain, env.Domain)
}

func wtStop(t *target, args []string) error {
	env, dir, _, err := wtTarget(t, args)
	if err != nil {
		return err
	}
	out, err := t.Exec(t.pre() + "cd " + shq(dir) + "\n" + composeEnvFilesShell + `export COMPOSE_PROJECT_NAME=` + shq(env.Project) +
		` COMPOSE_FILE="$(paste -sd: .data/compose.files)"` + "\ndocker compose stop")
	if err != nil {
		return fmt.Errorf("%w\n%s", err, tailLines(out, 20))
	}
	fmt.Printf("worktree %s stopped (its data is kept; start it again with docker compose in %s)\n", env.Name, dir)
	return nil
}

func wtRm(t *target, args []string) error {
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
	env, dir, _, err := wtTarget(t, names)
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
	// Unregister first and sync, so the edge router lets go of the project's networks before they are removed.
	if err := os.Remove(filepath.Join(t.stateDir(), "wt", env.Project+".json")); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := syncEdge(t); err != nil {
		return err
	}
	down := t.pre() + "cd " + shq(dir) + "\n" + composeEnvFilesShell + `export COMPOSE_PROJECT_NAME=` + shq(env.Project) +
		` COMPOSE_FILE="$(paste -sd: .data/compose.files 2>/dev/null)"` +
		"\n[ -n \"$COMPOSE_FILE\" ] && docker compose down -v --remove-orphans || true\n"
	if out, err := t.Exec(down); err != nil {
		return fmt.Errorf("docker compose down failed: %w\n%s", err, tailLines(out, 20))
	}
	rm := "git -C " + shq(filepath.Dir(filepath.Dir(dir))) + " worktree remove "
	if *force {
		rm += "--force "
	}
	if out, err := t.Exec(rm + shq(dir)); err != nil {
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

func readRegistrations(t *target) ([]wt.Registration, error) {
	files, _ := filepath.Glob(filepath.Join(t.stateDir(), "wt", "*.json"))
	var regs []wt.Registration
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var r wt.Registration
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, fmt.Errorf("the worktree registration %s is corrupt: %w", f, err)
		}
		regs = append(regs, r)
	}
	sort.Slice(regs, func(i, j int) bool { return regs[i].Project < regs[j].Project })
	return regs, nil
}

func wtLs(t *target) error {
	regs, err := readRegistrations(t)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tDOMAIN\tCONTAINERS\tDIR")
	for _, r := range regs {
		out, _ := t.Exec(t.pre() + `docker ps -q --filter label=com.docker.compose.project=` + shq(r.Project) + ` | wc -l`)
		fmt.Fprintf(tw, "%s\t%s\t%s running\t%s\n", r.Name, r.Domain, strings.TrimSpace(out), r.Dir)
	}
	return tw.Flush()
}

func baseArg(base string) string {
	if base == "" {
		return ""
	}
	return " " + shq(base)
}

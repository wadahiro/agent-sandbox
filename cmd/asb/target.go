package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/wadahiro/agent-sandbox/internal/home"
	"github.com/wadahiro/agent-sandbox/internal/lima"
	"github.com/wadahiro/agent-sandbox/internal/vm"
)

// target is where docker, git and the edge router live: a sandbox VM (everything is run through limactl, never on
// the host) or the local machine (docker and git run directly, as the user). The worktree and edge code is written
// against target and does not know which one it has.
type target struct {
	spec *vm.Spec // nil for the local machine
}

func (t *target) isVM() bool { return t.spec != nil }

// name is how the target is called in messages and state paths.
func (t *target) name() string {
	if t.isVM() {
		return t.spec.Name
	}
	return "local"
}

// hint is the command-line prefix that selects this target again ("-vm NAME " or nothing).
func (t *target) hint() string {
	if t.isVM() {
		return "-vm " + t.spec.Name + " "
	}
	return ""
}

// pre is prepended to every script. In a VM docker is rootless and its socket is not at the default place; locally the
// caller's own docker environment (DOCKER_HOST, contexts) is respected.
func (t *target) pre() string {
	if t.isVM() {
		return `export DOCKER_HOST="unix:///run/user/$(id -u)/docker.sock"` + "\n"
	}
	return ""
}

// stateDir holds the registrations and rules. It is on the host in both cases.
func (t *target) stateDir() string {
	if t.isVM() {
		return filepath.Join(home.VMDir(t.spec.Name), "edge")
	}
	return filepath.Join(home.Root(), "local", "edge")
}

// edgeDir is the directory the router container reads its dynamic files from. It must exist where docker runs.
func (t *target) edgeDir() string {
	if t.isVM() {
		return "$HOME/.asb/edge"
	}
	return filepath.Join(home.Root(), "local", "edge-rendered")
}

// Exec runs a script with bash and returns its combined output.
func (t *target) Exec(script string) (string, error) {
	if t.isVM() {
		return lima.Exec(t.spec.Instance(), script)
	}
	cmd := exec.Command("bash", "-s")
	cmd.Stdin = strings.NewReader(script)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	return buf.String(), err
}

// Pipe runs a command with the given standard input.
func (t *target) Pipe(stdin []byte, argv ...string) (string, error) {
	if t.isVM() {
		return lima.Pipe(t.spec.Instance(), stdin, argv...)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s: %w\n%s", strings.Join(argv, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// writeFile stores data at path (which may use $HOME) where docker runs, with a temporary name and a rename so that
// a watcher never sees a half-written file.
func (t *target) writeFile(path string, data []byte, mode string) error {
	_, err := t.Pipe(data, "bash", "-c", `set -e; f="`+path+`"; mkdir -p "$(dirname "$f")"; cat > "$f.tmp.$$" && chmod `+mode+` "$f.tmp.$$" && mv -f "$f.tmp.$$" "$f"`)
	return err
}

// resolveTarget takes "-vm NAME" from the front of args and returns the target and the remaining arguments.
func resolveTarget(args []string) (*target, []string, error) {
	if len(args) >= 2 && (args[0] == "-vm" || args[0] == "--vm") {
		spec, err := runningSpec(args[1])
		if err != nil {
			return nil, nil, err
		}
		return &target{spec: &spec}, args[2:], nil
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, nil, fmt.Errorf("docker is not installed on this machine; use -vm NAME to work inside a sandbox VM")
	}
	return &target{}, args, nil
}

// ensureStateDirs creates the host-side state directories of the target.
func (t *target) ensureStateDirs() error {
	for _, d := range []string{filepath.Join(t.stateDir(), "wt")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

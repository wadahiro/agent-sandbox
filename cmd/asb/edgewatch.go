package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wadahiro/agent-sandbox/internal/lima"
	"github.com/wadahiro/agent-sandbox/internal/vm"
)

// edgeWatch keeps the router in step with docker: when a container of a routed compose project starts, dies or is
// removed, the routes are resolved again. It runs next to docker's own events and needs no Docker socket in the router.
func edgeWatch(t *target) error {
	fmt.Fprintf(os.Stderr, "asb: watching docker events for %s\n", t.name())
	backoff := time.Second
	for {
		if t.isVM() {
			if _, err := vm.Load(t.spec.Name); err != nil {
				return nil // the VM was destroyed
			}
			if st, _ := lima.Status(t.spec.Instance()); st != "Running" {
				time.Sleep(backoff)
				backoff = nextBackoff(backoff)
				continue
			}
		}
		if err := syncEdge(t); err != nil {
			fmt.Fprintf(os.Stderr, "asb: sync: %v\n", err)
		}
		started := time.Now()
		err := t.watchOnce()
		if time.Since(started) > time.Minute {
			backoff = time.Second
		}
		fmt.Fprintf(os.Stderr, "asb: docker events ended (%v); retrying in %s\n", err, backoff)
		time.Sleep(backoff)
		backoff = nextBackoff(backoff)
	}
}

func nextBackoff(d time.Duration) time.Duration {
	if d *= 2; d > 30*time.Second {
		return 30 * time.Second
	}
	return d
}

// watchOnce streams docker events until the stream ends. Events caused by the router itself are ignored, and a burst
// of events (a compose up) leads to a single sync.
func (t *target) watchOnce() error {
	script := t.pre() + `exec docker events --filter type=container --filter event=start --filter event=die --filter event=destroy ` +
		`--format '{{.Actor.Attributes.name}}|{{index .Actor.Attributes "com.docker.compose.project"}}'`
	var cmd *exec.Cmd
	if t.isVM() {
		cmd = exec.Command("limactl", "shell", t.spec.Instance(), "--", "bash", "-c", script)
	} else {
		cmd = exec.Command("bash", "-c", script)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()

	events := make(chan string, 64)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			events <- sc.Text()
		}
		close(events)
	}()
	var timer <-chan time.Time
	for {
		select {
		case l, ok := <-events:
			if !ok {
				return fmt.Errorf("stream closed")
			}
			f := strings.SplitN(l, "|", 2)
			if len(f) != 2 || f[0] == "asb-edge" || f[1] == "" || !t.routes(f[1]) {
				continue
			}
			if timer == nil {
				timer = time.After(700 * time.Millisecond)
			}
		case <-timer:
			timer = nil
			if err := syncEdge(t); err != nil {
				fmt.Fprintf(os.Stderr, "asb: sync: %v\n", err)
			}
		}
	}
}

// routes reports whether any rule or worktree refers to the compose project.
func (t *target) routes(project string) bool {
	rs, _ := t.loadRules()
	for _, r := range rs {
		if r.Project == project {
			return true
		}
	}
	regs, _ := readRegistrations(t)
	for _, g := range regs {
		if g.Project == project {
			return true
		}
	}
	return false
}

func (t *target) watchPIDFile() string { return filepath.Join(t.stateDir(), "watch.pid") }

// startWatcher runs "asb edge watch" for a VM in the background, once.
func startWatcher(spec vm.Spec) error {
	t := &target{spec: &spec}
	if err := t.ensureStateDirs(); err != nil {
		return err
	}
	stopWatcher(spec.Name)
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	logf, err := os.OpenFile(filepath.Join(t.stateDir(), "watch.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.Command(exe, "edge", "-vm", spec.Name, "watch")
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := os.WriteFile(t.watchPIDFile(), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// stopWatcher ends the watcher of a VM if one runs (the pid must still be an "asb ... edge" process).
func stopWatcher(name string) {
	t := &target{spec: &vm.Spec{Name: name}}
	b, err := os.ReadFile(t.watchPIDFile())
	if err != nil {
		return
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if pid > 0 && syscall.Kill(pid, 0) == nil {
		if out, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "command=").Output(); err == nil && strings.Contains(string(out), " edge ") {
			syscall.Kill(pid, syscall.SIGTERM)
		}
	}
	os.Remove(t.watchPIDFile())
}

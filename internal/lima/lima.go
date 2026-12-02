// Package lima is a thin wrapper around the limactl command line.
package lima

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Run runs limactl with the given arguments and returns its combined output.
func Run(args ...string) (string, error) {
	cmd := exec.Command("limactl", args...)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	out := strings.TrimSpace(buf.String())
	if err != nil {
		return out, fmt.Errorf("limactl %s: %w\n%s", strings.Join(args, " "), err, tail(out, 1500))
	}
	return out, nil
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "..." + s[len(s)-n:]
}

// Status returns the Lima status of an instance ("Running", "Stopped", ...) or "" if it does not exist.
func Status(instance string) (string, error) {
	out, err := Run("list", "--format", "{{.Name}} {{.Status}}")
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && f[0] == instance {
			return f[1], nil
		}
	}
	return "", nil
}

func Create(instance, yamlPath string) error {
	_, err := Run("create", "--name", instance, "--tty=false", yamlPath)
	return err
}

func Start(instance string) error {
	_, err := Run("start", "--tty=false", instance)
	return err
}

func Stop(instance string) error {
	_, err := Run("stop", instance)
	return err
}

// Edit changes the settings of a stopped instance. Lima keeps its own copy of the definition, so this is the only way
// to change mounts, forwards, CPUs or memory without re-creating the instance (and losing its disk).
func Edit(instance string, setArgs ...string) error {
	_, err := Run(append([]string{"edit", "--tty=false", instance}, setArgs...)...)
	return err
}

func Delete(instance string) error {
	_, err := Run("delete", "--force", instance)
	return err
}

// Shell runs a command in the VM with the caller's stdio attached. With no command it opens a login shell.
func Shell(instance string, command ...string) error {
	args := append([]string{"shell", instance}, command...)
	cmd := exec.Command("limactl", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// Exec runs a script (read from stdin by bash) in the VM and returns its output.
func Exec(instance, script string) (string, error) {
	cmd := exec.Command("limactl", "shell", instance, "--", "bash", "-s")
	cmd.Stdin = strings.NewReader(script)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	return buf.String(), err
}

// Copy copies a host file into the VM.
func Copy(instance, local, remote string) error {
	_, err := Run("copy", local, instance+":"+remote)
	return err
}

// Pipe runs a command in the VM with the given bytes on its standard input and returns the combined output.
func Pipe(instance string, stdin []byte, argv ...string) (string, error) {
	args := append([]string{"shell", instance, "--"}, argv...)
	cmd := exec.Command("limactl", args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%s: %w\n%s", strings.Join(argv, " "), err, tail(strings.TrimSpace(errb.String()), 800))
	}
	return out.String(), nil
}

// SSHConfig is the path of the ssh configuration Lima writes for a running instance. Its ControlMaster socket lets
// a forward be added to or removed from the live connection ("ssh -O forward|cancel"), without restarting the VM.
func SSHConfig(instance string) string {
	dir := os.Getenv("LIMA_HOME")
	if dir == "" {
		h, _ := os.UserHomeDir()
		dir = h + "/.lima"
	}
	return dir + "/" + instance + "/ssh.config"
}

// Forward adds (or, with cancel, removes) a local forward on the live ssh connection of the instance:
// host on the Mac to 127.0.0.1:guest in the VM. Ports below 1024 listen on every interface, because macOS lets
// an unprivileged process bind them only that way; the others listen on 127.0.0.1.
func Forward(instance string, host, guest int, cancel bool) error {
	op := "forward"
	if cancel {
		op = "cancel"
	}
	bind := "127.0.0.1"
	if host < 1024 {
		bind = "0.0.0.0"
	}
	spec := fmt.Sprintf("%s:%d:127.0.0.1:%d", bind, host, guest)
	cmd := exec.Command("ssh", "-F", SSHConfig(instance), "-O", op, "-L", spec, "lima-"+instance)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ssh -O %s -L %s: %w\n%s", op, spec, err, strings.TrimSpace(buf.String()))
	}
	return nil
}

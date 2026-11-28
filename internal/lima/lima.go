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

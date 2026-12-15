package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/wadahiro/agent-sandbox/internal/home"
	"github.com/wadahiro/agent-sandbox/internal/lima"
	"github.com/wadahiro/agent-sandbox/internal/vm"
)

const bootstrapMarker = "/var/lib/asb-bootstrapped"

// setBootstrapWindow adds the hosts of the first-boot installation to the VM's proxy profile, or takes them out.
// The state is saved before the profile is written, so that a crash in between is healed by the next asb up.
func setBootstrapWindow(spec *vm.Spec, open bool) error {
	spec.BootstrapOpen = open
	if err := spec.Save(); err != nil {
		return err
	}
	return applyProfile(*spec)
}

// finishBootstrap closes the bootstrap window, whether or not the installation worked, and then reports whether it
// did. started is false when limactl start failed: the marker cannot be read then, and the window is only closed.
func finishBootstrap(spec *vm.Spec, started bool, since time.Time) error {
	if err := setBootstrapWindow(spec, false); err != nil {
		return err
	}
	if !started {
		return nil
	}
	if out, err := lima.Exec(spec.Instance(), "test -e "+bootstrapMarker+" && echo yes"); err == nil && strings.TrimSpace(out) == "yes" {
		spec.BootstrapPending = false
		return spec.Save()
	}
	fmt.Fprintf(os.Stderr, "asb: the installation of packages and Docker in %q did not finish.\n", spec.Name)
	if out, err := lima.Exec(spec.Instance(), "tail -n 25 /var/log/asb-bootstrap.log 2>&1"); err == nil && strings.TrimSpace(out) != "" {
		fmt.Fprintf(os.Stderr, "--- end of /var/log/asb-bootstrap.log in the VM\n%s\n---\n", strings.TrimSpace(out))
	}
	if f, err := os.Open(home.ProxyLog()); err == nil {
		defer f.Close()
		if hosts := deniedHosts(f, spec.Name, since); len(hosts) > 0 {
			fmt.Fprintf(os.Stderr, "names the proxy refused while it ran (they may need to be in vm.BootstrapAllow): %s\n", strings.Join(hosts, ", "))
		}
	}
	return fmt.Errorf("the VM is running but has no Docker; fix the cause and run asb down %s && asb up again, or asb destroy %s to start over", spec.Name, spec.Name)
}

// deniedHosts lists the names the proxy answered with NXDOMAIN for the profile since the given time.
func deniedHosts(r io.Reader, profile string, since time.Time) []string {
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, " profile="+profile+" ") || !strings.Contains(line, "action=nxdomain") {
			continue
		}
		f := logFields(line)
		if t, err := time.Parse(time.RFC3339Nano, f["time"]); err != nil || t.Before(since) {
			continue
		}
		name := strings.TrimSuffix(f["name"], ".")
		if name == "" || strings.HasSuffix(name, ".lan") { // the VM's search-domain retries
			continue
		}
		seen[name] = true
	}
	var out []string
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// logFields splits a slog text line into its key=value pairs (values contain no spaces in the lines used here).
func logFields(line string) map[string]string {
	m := map[string]string{}
	for _, kv := range strings.Fields(line) {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	return m
}

// finishPackages records which declared apt packages the VM has now, and says which ones it lacks and why. The
// window is already closed; a failure is reported but does not fail asb up, because the VM itself is usable.
func finishPackages(spec *vm.Spec, since time.Time) {
	if len(spec.Packages) == 0 {
		spec.PackagesDone = nil
		_ = spec.Save()
		return
	}
	var done []string
	for _, p := range spec.Packages {
		if _, err := lima.Exec(spec.Instance(), "dpkg -s "+p+" >/dev/null 2>&1"); err == nil {
			done = append(done, p)
		}
	}
	spec.PackagesDone = done
	if err := spec.Save(); err != nil {
		fmt.Fprintf(os.Stderr, "asb: %v\n", err)
	}
	missing := spec.PackagesMissing()
	if len(missing) == 0 {
		fmt.Printf("packages installed: %s\n", strings.Join(spec.Packages, ", "))
		return
	}
	fmt.Fprintf(os.Stderr, "asb: could not install %s in %q.\n", strings.Join(missing, ", "), spec.Name)
	if out, err := lima.Exec(spec.Instance(), "tail -n 15 /var/log/asb-packages.log 2>&1"); err == nil && strings.TrimSpace(out) != "" {
		fmt.Fprintf(os.Stderr, "--- end of /var/log/asb-packages.log in the VM\n%s\n---\n", strings.TrimSpace(out))
	}
	if f, err := os.Open(home.ProxyLog()); err == nil {
		defer f.Close()
		if hosts := deniedHosts(f, spec.Name, since); len(hosts) > 0 {
			fmt.Fprintf(os.Stderr, "names the proxy refused while it ran: %s\n", strings.Join(hosts, ", "))
		}
	}
	fmt.Fprintf(os.Stderr, "check the names (apt-cache policy NAME in the VM), then asb down %s && asb up to try again\n", spec.Name)
}

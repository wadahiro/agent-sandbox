package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/wadahiro/agent-sandbox/internal/lima"
	"github.com/wadahiro/agent-sandbox/internal/vm"
)

// cmdPort publishes VM ports on the host's 127.0.0.1 while the VM runs, like "sbx port publish". Nothing is
// forwarded unless asked for. The forward is added to the live ssh connection, so the VM is not restarted.
func cmdPort(args []string) error {
	fs := flag.NewFlagSet("port", flag.ExitOnError)
	name, rest, err := needName(fs, args)
	if err != nil {
		return err
	}
	fs.Parse(rest)
	spec, err := vm.Load(name)
	if err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("usage: asb port NAME publish|unpublish|ls [[HOST:]GUEST...]")
	}
	verb, specs := fs.Arg(0), fs.Args()[1:]
	switch verb {
	case "ls":
		return portLs(spec)
	case "publish":
		if len(specs) == 0 {
			return fmt.Errorf("usage: asb port %s publish [HOST:]GUEST...", name)
		}
		for _, s := range specs {
			f, err := parsePortSpec(s)
			if err != nil {
				return err
			}
			if err := publishPort(&spec, f); err != nil {
				return err
			}
		}
		return nil
	case "unpublish":
		if len(specs) == 0 {
			return fmt.Errorf("usage: asb port %s unpublish [HOST:]GUEST...", name)
		}
		for _, s := range specs {
			f, err := parsePortSpec(s)
			if err != nil {
				return err
			}
			if err := unpublishPort(&spec, f); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("unknown port command %q (publish, unpublish, ls)", verb)
}

// parsePortSpec reads "GUEST" or "HOST:GUEST". Host ports below 1024 are refused: those need -forward at creation.
func parsePortSpec(s string) (vm.Forward, error) {
	host, guest := s, s
	if i := strings.Index(s, ":"); i >= 0 {
		host, guest = s[:i], s[i+1:]
	}
	h, err1 := strconv.Atoi(host)
	g, err2 := strconv.Atoi(guest)
	if err1 != nil || err2 != nil || g < 1 || g > 65535 || h < 1 || h > 65535 {
		return vm.Forward{}, fmt.Errorf("port spec %q: use GUEST or HOST:GUEST", s)
	}
	if h < 1024 {
		return vm.Forward{}, fmt.Errorf("host port %d is below 1024; use \"asb up -forward\" for 80/443 (they listen on all interfaces)", h)
	}
	return vm.Forward{Guest: g, Host: h}, nil
}

func running(spec vm.Spec) error {
	st, err := lima.Status(spec.Instance())
	if err != nil {
		return err
	}
	if st != "Running" {
		return fmt.Errorf("the VM %q is not running (%s); published ports are re-applied by \"asb up\"", spec.Name, orDash(st))
	}
	return nil
}

func publishPort(spec *vm.Spec, f vm.Forward) error {
	for _, p := range spec.Published {
		if p.Host == f.Host && p.Guest == f.Guest {
			fmt.Printf("already published: 127.0.0.1:%d -> %d\n", f.Host, f.Guest)
			return nil
		}
		if p.Host == f.Host {
			return fmt.Errorf("host port %d already forwards to VM port %d; unpublish it first", f.Host, p.Guest)
		}
	}
	for _, p := range spec.Forwards {
		if p.Host == f.Host {
			return fmt.Errorf("host port %d is already forwarded by \"asb up -forward\"", f.Host)
		}
	}
	if o := vm.HostPortOwner(spec.Name, f.Host); o != "" {
		return fmt.Errorf("host port %d is already forwarded by the VM %q; only one VM can own a host port", f.Host, o)
	}
	if !vm.HostPortFree(f.Host) {
		return fmt.Errorf("host port %d is already in use by another process", f.Host)
	}
	if err := running(*spec); err != nil {
		return err
	}
	if err := lima.Forward(spec.Instance(), f.Host, f.Guest, false); err != nil {
		return err
	}
	spec.Published = append(spec.Published, f)
	if err := spec.Save(); err != nil {
		return err
	}
	fmt.Printf("http://127.0.0.1:%d -> VM port %d\n", f.Host, f.Guest)
	return nil
}

func unpublishPort(spec *vm.Spec, f vm.Forward) error {
	// "unpublish 3000" means the forward whose host port is 3000, whatever it points to.
	idx := -1
	for i, p := range spec.Published {
		if p.Host == f.Host && (p.Guest == f.Guest || f.Host == f.Guest) {
			idx = i
		}
	}
	if idx < 0 {
		return fmt.Errorf("host port %d is not published for %s", f.Host, spec.Name)
	}
	p := spec.Published[idx]
	if err := running(*spec); err == nil {
		if err := lima.Forward(spec.Instance(), p.Host, p.Guest, true); err != nil {
			fmt.Fprintf(os.Stderr, "asb: %v (removing the record anyway)\n", err)
		}
	}
	spec.Published = append(spec.Published[:idx], spec.Published[idx+1:]...)
	if err := spec.Save(); err != nil {
		return err
	}
	fmt.Printf("unpublished 127.0.0.1:%d\n", p.Host)
	return nil
}

func portLs(spec vm.Spec) error {
	fmt.Printf("%-24s %s\n", "HOST", "VM")
	for _, f := range spec.Forwards {
		fmt.Printf("%-24s %d   (asb up -forward)\n", fmt.Sprintf("%s:%d", f.HostIP(), f.Host), f.Guest)
	}
	for _, f := range spec.Published {
		fmt.Printf("%-24s %d\n", fmt.Sprintf("127.0.0.1:%d", f.Host), f.Guest)
	}
	return nil
}

// restorePublished re-applies the recorded forwards after the VM (and with it the ssh connection) restarted.
// A host port that is taken meanwhile is reported and skipped.
func restorePublished(spec vm.Spec) {
	for _, f := range spec.Published {
		if err := lima.Forward(spec.Instance(), f.Host, f.Guest, false); err != nil {
			fmt.Fprintf(os.Stderr, "asb: could not publish 127.0.0.1:%d -> %d: %v\n", f.Host, f.Guest, err)
		}
	}
}

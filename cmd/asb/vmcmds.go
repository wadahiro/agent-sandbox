package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/wadahiro/agent-sandbox/internal/home"
	"github.com/wadahiro/agent-sandbox/internal/lima"
	"github.com/wadahiro/agent-sandbox/internal/vm"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func needName(fs *flag.FlagSet, args []string) (string, []string, error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", nil, fmt.Errorf("usage: asb %s NAME [flags]", fs.Name())
	}
	return args[0], args[1:], nil
}

func cmdUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	cpus := fs.Int("cpus", 2, "CPU cores (new VMs)")
	mem := fs.Int("memory", 4, "memory in GiB (new VMs)")
	disk := fs.Int("disk", 40, "disk in GiB (new VMs)")
	vmType := fs.String("vm-type", "vz", "Lima VM type: vz (default) or qemu (older macOS / Intel Macs without vz)")
	var rw, ro, allow, fwd multiFlag
	fs.Var(&rw, "mount", "host directory to mount read-write at the same path (repeatable; never the home directory)")
	fs.Var(&ro, "mount-ro", "host directory to mount read-only (repeatable)")
	fs.Var(&allow, "allow", `extra allowed host: regex or regex:port,port, e.g. '^github\.com$:443' (repeatable)`)
	fs.Var(&fwd, "forward", "guest:host port to forward to the host (repeatable). Host ports >= 1024 listen on 127.0.0.1; ports below 1024 (80, 443) listen on all interfaces")
	name, rest, err := needName(fs, args)
	if err != nil {
		return err
	}
	fs.Parse(rest)

	spec, err := vm.Load(name)
	isNew := err != nil
	if isNew {
		if err := vm.ValidateName(name); err != nil {
			return err
		}
		used, err := vm.UsedSlots()
		if err != nil {
			return err
		}
		slot, err := vm.AllocateSlot(used)
		if err != nil {
			return err
		}
		spec = vm.Spec{Name: name, Slot: slot, VMType: *vmType, CPUs: *cpus, MemoryGiB: *mem, DiskGiB: *disk,
			HostGateway: vm.DefaultGateway, Ports: vm.PortsFor(slot), Allow: allow, CreatedAt: time.Now()}
		for _, p := range rw {
			real, err := vm.CheckMount(p)
			if err != nil {
				return err
			}
			spec.Mounts = append(spec.Mounts, vm.Mount{Path: real, Writable: true})
		}
		for _, p := range ro {
			real, err := vm.CheckMount(p)
			if err != nil {
				return err
			}
			spec.Mounts = append(spec.Mounts, vm.Mount{Path: real, Writable: false})
		}
		for _, f := range fwd {
			var g, h int
			if _, err := fmt.Sscanf(f, "%d:%d", &g, &h); err != nil {
				return fmt.Errorf("-forward %q: use guest:host", f)
			}
			spec.Forwards = append(spec.Forwards, vm.Forward{Guest: g, Host: h})
		}
		if err := spec.Validate(); err != nil {
			return err
		}
		if err := vm.CheckForwardsFree(spec); err != nil {
			return err
		}
		for _, f := range spec.Forwards {
			if f.ExposesLAN() {
				fmt.Fprintf(os.Stderr, "asb: warning: host port %d is below 1024, so macOS only allows it on every interface: it will be reachable from your network, not just from this machine\n", f.Host)
			}
		}
		y, err := spec.LimaYAML()
		if err != nil {
			return err
		}
		if err := spec.Save(); err != nil {
			return err
		}
		if err := os.WriteFile(home.LimaYAML(name), y, 0o600); err != nil {
			return err
		}
	} else if len(rw)+len(ro)+len(allow)+len(fwd) > 0 {
		fmt.Fprintln(os.Stderr, "asb: the VM already exists; mounts, allow list and forwards are fixed at creation (destroy and re-create to change them)")
	}

	pc, err := spec.Profile()
	if err != nil {
		return err
	}
	if err := writeProfile(name, pc); err != nil {
		return err
	}
	if err := ensureProxy(); err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	if err := waitListening(spec.Ports.Explicit, 10*time.Second); err != nil {
		return err
	}

	st, err := lima.Status(spec.Instance())
	if err != nil {
		return err
	}
	switch st {
	case "":
		fmt.Printf("creating %s (first boot installs Docker; this takes a few minutes)...\n", spec.Instance())
		if err := lima.Create(spec.Instance(), home.LimaYAML(name)); err != nil {
			return fmt.Errorf("%w\n(the state is kept; run \"asb destroy %s\" to start over)", err, name)
		}
		fallthrough
	case "Stopped":
		if err := lima.Start(spec.Instance()); err != nil {
			return err
		}
	case "Running":
	default:
		return fmt.Errorf("the VM is in state %q", st)
	}
	fmt.Printf("VM %q is running (proxy ports %d-%d on 127.0.0.1).\n  asb shell %s\n  asb doctor %s\n", name, spec.Ports.Explicit, spec.Ports.Login, name, name)
	return nil
}

func cmdDown(args []string) error {
	fs := flag.NewFlagSet("down", flag.ExitOnError)
	name, _, err := needName(fs, args)
	if err != nil {
		return err
	}
	spec, err := vm.Load(name)
	if err != nil {
		return err
	}
	st, err := lima.Status(spec.Instance())
	if err != nil {
		return err
	}
	if st != "Running" {
		fmt.Printf("%s is not running (%s)\n", name, orDash(st))
		return nil
	}
	return lima.Stop(spec.Instance())
}

func cmdDestroy(args []string) error {
	fs := flag.NewFlagSet("destroy", flag.ExitOnError)
	yes := fs.Bool("y", false, "do not ask for confirmation")
	name, rest, err := needName(fs, args)
	if err != nil {
		return err
	}
	fs.Parse(rest)
	spec, err := vm.Load(name)
	if err != nil {
		return err
	}
	if !*yes {
		fmt.Printf("Delete VM %q with its disk (images, volumes, anything stored inside)? [y/N] ", name)
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			return fmt.Errorf("aborted")
		}
	}
	if st, _ := lima.Status(spec.Instance()); st != "" {
		if err := lima.Delete(spec.Instance()); err != nil {
			return err
		}
	}
	if err := removeProfile(name); err != nil {
		return err
	}
	if err := vm.Remove(name); err != nil {
		return err
	}
	if pid := readPID(); proxyAlive(pid) {
		_ = ensureProxy() // reload so the profile's listeners go away
	}
	fmt.Printf("destroyed %q\n", name)
	return nil
}

func cmdShell(args []string) error {
	fs := flag.NewFlagSet("shell", flag.ExitOnError)
	name, rest, err := needName(fs, args)
	if err != nil {
		return err
	}
	spec, err := vm.Load(name)
	if err != nil {
		return err
	}
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	return lima.Shell(spec.Instance(), rest...)
}

func cmdLs(args []string) error {
	specs, err := vm.List()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSTATUS\tCPUS\tMEMORY\tDISK\tPORTS\tMOUNTS")
	for _, s := range specs {
		st, _ := lima.Status(s.Instance())
		var m []string
		for _, mt := range s.Mounts {
			mode := "ro"
			if mt.Writable {
				mode = "rw"
			}
			m = append(m, mt.Path+":"+mode)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%dGiB\t%dGiB\t%d-%d\t%s\n", s.Name, orDash(st), s.CPUs, s.MemoryGiB, s.DiskGiB,
			s.Ports.Explicit, s.Ports.Login, orDash(strings.Join(m, ",")))
	}
	return tw.Flush()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

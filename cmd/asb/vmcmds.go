package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
	autonomy := fs.String("autonomy", "", "default autonomy for asb run (new VMs): ask, edits, allowlist or full")
	var presets multiFlag
	fs.Var(&presets, "allow-preset", "allow a toolchain's hosts: "+presetNames()+" (repeatable)")
	fs.Var(&allow, "allow", `extra allowed host: regex or regex:port,port, e.g. '^github\.com$:443' (repeatable)`)
	fs.Var(&fwd, "forward", "guest:host port to forward to the host (repeatable). Host ports >= 1024 listen on 127.0.0.1; ports below 1024 (80, 443) listen on all interfaces")
	project := fs.String("project", ".", "project directory with an asb.yaml (used when no NAME is given)")
	yes := fs.Bool("y", false, "do not ask before stopping a running VM to apply changes from asb.yaml")
	var name string
	var proj *vm.Project
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name = args[0]
		fs.Parse(args[1:])
	} else {
		fs.Parse(args)
		set := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		for _, f := range []string{"cpus", "memory", "disk", "vm-type", "mount", "mount-ro", "autonomy", "allow-preset", "allow", "forward"} {
			if set[f] {
				return fmt.Errorf("-%s is not used with %s: write it in the asb.yaml of the project", f, vm.ProjectFile)
			}
		}
		p, err := vm.LoadProject(*project)
		if err != nil {
			return err
		}
		proj, name = &p, p.Name
	}

	spec, err := vm.Load(name)
	isNew := err != nil
	if proj != nil && !isNew && spec.ProjectDir != proj.Dir {
		if spec.ProjectDir == "" {
			return fmt.Errorf("the VM %q was created with flags, not from a project; destroy it first (asb destroy %s) or use another name in %s", name, name, vm.ProjectFile)
		}
		return fmt.Errorf("the VM %q belongs to the project %s; use another name in %s or destroy that VM", name, spec.ProjectDir, vm.ProjectFile)
	}
	if proj == nil && !isNew && spec.ProjectDir != "" {
		return fmt.Errorf("the VM %q is declared by %s/%s; run asb up in that directory (or with -project)", name, spec.ProjectDir, vm.ProjectFile)
	}
	// Lima checks its sudoers file before every start; find out before a VM is created, not after minutes of work.
	if st, _ := lima.Status(vm.InstancePrefix + name); st != "Running" {
		if err := lima.CheckSudoers(); err != nil {
			return err
		}
	}
	if isNew && proj != nil {
		if o, ok := vm.OtherVMOfProject(name, proj.Dir); ok {
			return fmt.Errorf("this project already declares the VM %q; put name: %s back in %s, or destroy it first (asb destroy %s)", o.Name, o.Name, vm.ProjectFile, o.Name)
		}
		if err := createFromProject(*proj); err != nil {
			return err
		}
		spec, err = vm.Load(name)
		if err != nil {
			return err
		}
	} else if isNew {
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
		if !vm.ValidAutonomy(*autonomy) {
			return fmt.Errorf("unknown autonomy %q (known: %s)", *autonomy, strings.Join(vm.AutonomyLevels, ", "))
		}
		for _, pr := range presets {
			entries, ok := vm.AllowPresets[pr]
			if !ok {
				return fmt.Errorf("unknown allow preset %q (known: %s)", pr, presetNames())
			}
			allow = append(allow, entries...)
		}
		spec = vm.Spec{Name: name, Slot: slot, VMType: *vmType, CPUs: *cpus, MemoryGiB: *mem, DiskGiB: *disk,
			HostGateway: vm.DefaultGateway, Ports: vm.PortsFor(slot), Allow: allow, Autonomy: *autonomy, CreatedAt: time.Now(),
			BootstrapPending: true}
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
		warnLAN(spec.Forwards)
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
	} else if proj != nil {
		if err := reconcileProject(&spec, *proj, *yes); err != nil {
			return err
		}
	} else if len(rw)+len(ro)+len(allow)+len(fwd) > 0 {
		fmt.Fprintln(os.Stderr, "asb: the VM already exists, so these flags are ignored; mounts and forwards are fixed at creation in flag mode (destroy and re-create to change them), and the allow command changes the allow list. A VM created from a project directory (asb.yaml) can be changed by editing the file and running asb up again")
	}

	if !isNew {
		if err := healStaleLoginWindow(&spec); err != nil {
			return err
		}
		if spec.BootstrapOpen { // asb was killed while the window was open: it opens only during a start below
			spec.BootstrapOpen = false
			if err := spec.Save(); err != nil {
				return err
			}
		}
	}
	if err := applyProfile(spec); err != nil {
		return fmt.Errorf("proxy: %w", err)
	}

	st, err := lima.Status(spec.Instance())
	if err != nil {
		return err
	}
	switch st {
	case "":
		fmt.Printf("creating %s (first boot installs Docker; this takes a few minutes)...\n", spec.Instance())
		if err := lima.Create(spec.Instance(), home.LimaYAML(name)); err != nil {
			return fmt.Errorf("%w\n(the state is kept; run \"asb destroy %s\" to start over)", lima.ExplainStartError(err), name)
		}
		fallthrough
	case "Stopped":
		// Until the installation of packages and Docker has been seen to finish, its hosts are allowed for the length
		// of this start, and only then.
		// The same window serves the apt packages asb.yaml declares and the VM has not got yet.
		began := time.Now()
		window := spec.BootstrapPending || spec.PackagesPending()
		if window {
			if err := setBootstrapWindow(&spec, true); err != nil {
				return err
			}
		}
		startErr := lima.Start(spec.Instance())
		if spec.BootstrapPending {
			if err := finishBootstrap(&spec, startErr == nil, began); err != nil && startErr == nil {
				return err
			}
		} else if window {
			if err := setBootstrapWindow(&spec, false); err != nil && startErr == nil {
				return err
			}
		}
		if startErr != nil {
			return lima.ExplainStartError(startErr)
		}
		if window {
			finishPackages(&spec, began)
		}
	case "Running":
	default:
		return fmt.Errorf("the VM is in state %q", st)
	}
	if st == "Running" && spec.PackagesPending() {
		fmt.Fprintf(os.Stderr, "asb: packages not installed yet (%s); the VM installs them when it starts: asb down %s && asb up\n", strings.Join(spec.PackagesMissing(), ", "), name)
	}
	if proj != nil {
		ensureTools(spec, proj.Tools)
		ensureMiseTools(spec, proj.MiseTools)
	}
	prepareClaudeCommands(spec)
	restorePublished(spec)
	if err := startWatcher(spec); err != nil {
		fmt.Fprintf(os.Stderr, "asb: could not start the edge watcher: %v\n", err)
	}
	fmt.Printf("VM %q is running (proxy ports %d-%d on 127.0.0.1).\n  asb shell %s\n  asb doctor %s\n", name, spec.Ports.Explicit, spec.Ports.Login, name, name)
	return nil
}

// cmdInit writes an asb.yaml for a new project directory.
func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	name := fs.String("name", "", "VM name (default: the name of the directory)")
	var rw, ro multiFlag
	fs.Var(&rw, "mount", "host directory to mount read-write (repeatable)")
	fs.Var(&ro, "mount-ro", "host directory to mount read-only (repeatable)")
	dir := "."
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		dir, args = args[0], args[1:]
	}
	fs.Parse(args)
	if *name != "" {
		if err := vm.ValidateName(*name); err != nil {
			return err
		}
	}
	path, err := vm.InitProject(dir, *name, rw, ro)
	if err != nil {
		return err
	}
	fmt.Printf("wrote %s\nedit it, then: cd %s && asb up\n", path, filepath.Dir(path))
	return nil
}

func warnLAN(fwds []vm.Forward) {
	for _, f := range fwds {
		if f.ExposesLAN() {
			fmt.Fprintf(os.Stderr, "asb: warning: host port %d is below 1024, so macOS only allows it on every interface: it will be reachable from your network, not just from this machine\n", f.Host)
		}
	}
}

// createFromProject records a new VM declared by an asb.yaml and renders its Lima definition.
func createFromProject(p vm.Project) error {
	used, err := vm.UsedSlots()
	if err != nil {
		return err
	}
	slot, err := vm.AllocateSlot(used)
	if err != nil {
		return err
	}
	spec := p.NewSpec(slot)
	spec.CreatedAt = time.Now()
	if err := spec.Validate(); err != nil {
		return err
	}
	if err := vm.CheckForwardsFree(spec); err != nil {
		return err
	}
	warnLAN(spec.Forwards)
	y, err := spec.LimaYAML()
	if err != nil {
		return err
	}
	if err := spec.Save(); err != nil {
		return err
	}
	return os.WriteFile(home.LimaYAML(spec.Name), y, 0o600)
}

// reconcileProject brings an existing VM in line with its asb.yaml. Allow list and autonomy only need the proxy
// profile; mounts, forwards, CPUs and memory need the VM stopped while Lima's own copy of the definition is edited
// (the disk, and everything stored on it, stays); VM type and disk size cannot change.
func reconcileProject(spec *vm.Spec, p vm.Project, yes bool) error {
	plan := vm.PlanFor(*spec, p.Declared)
	if plan.Change == vm.Unchanged {
		return nil
	}
	if plan.Change == vm.Recreate {
		return fmt.Errorf("%s cannot be applied to the existing VM (%s); destroy it to change that: asb destroy %s", vm.ProjectFile, strings.Join(plan.Reasons, ", "), spec.Name)
	}
	next := *spec
	next.Apply(p.Declared)
	if err := next.Validate(); err != nil {
		return err
	}
	if plan.Change == vm.ProfileOnly {
		if err := next.Save(); err != nil {
			return err
		}
		*spec = next
		fmt.Printf("applied from %s: %s\n", vm.ProjectFile, strings.Join(plan.Reasons, ", "))
		return nil
	}
	added := next
	added.Forwards = vm.NewForwards(*spec, p.Declared)
	if err := vm.CheckForwardsFree(added); err != nil {
		return err
	}
	warnLAN(added.Forwards)
	st, err := lima.Status(spec.Instance())
	if err != nil {
		return err
	}
	if st == "Running" {
		if !yes {
			fmt.Printf("%s changed (%s). The VM %q has to stop and start again; anything running inside it ends. Continue? [y/N] ", vm.ProjectFile, strings.Join(plan.Reasons, ", "), spec.Name)
			ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
				return fmt.Errorf("aborted")
			}
		}
		stopWatcher(spec.Name)
		if err := lima.Stop(spec.Instance()); err != nil {
			return err
		}
	}
	if st != "" {
		args, err := next.LimaEditArgs()
		if err != nil {
			return err
		}
		if err := lima.Edit(spec.Instance(), args...); err != nil {
			return err
		}
	}
	y, err := next.LimaYAML()
	if err != nil {
		return err
	}
	if err := os.WriteFile(home.LimaYAML(spec.Name), y, 0o600); err != nil {
		return err
	}
	if err := next.Save(); err != nil {
		return err
	}
	*spec = next
	fmt.Printf("applied from %s: %s\n", vm.ProjectFile, strings.Join(plan.Reasons, ", "))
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
	stopWatcher(name)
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
	stopWatcher(name)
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
			where := mt.Path
			if !mt.SamePath() {
				where += "->" + mt.MountPoint()
			}
			m = append(m, where+":"+mode)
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

func presetNames() string {
	var n []string
	for k := range vm.AllowPresets {
		n = append(n, k)
	}
	sort.Strings(n)
	return strings.Join(n, ", ")
}

// cmdAllow changes a VM's allow list after creation. The proxy picks the new profile up with a reload; the VM and the
// connections of other VMs are not touched.
func cmdAllow(args []string) error {
	fs := flag.NewFlagSet("allow", flag.ExitOnError)
	var presets multiFlag
	fs.Var(&presets, "preset", "toolchain preset to add (or remove): "+presetNames()+" (repeatable)")
	remove := fs.Bool("remove", false, "remove the given entries and presets instead of adding them")
	name, rest, err := needName(fs, args)
	if err != nil {
		return err
	}
	fs.Parse(rest)
	spec, err := vm.Load(name)
	if err != nil {
		return fmt.Errorf("no VM named %q", name)
	}
	entries := append([]string{}, fs.Args()...)
	for _, pr := range presets {
		e, ok := vm.AllowPresets[pr]
		if !ok {
			return fmt.Errorf("unknown allow preset %q (known: %s)", pr, presetNames())
		}
		entries = append(entries, e...)
	}
	if len(entries) == 0 {
		fmt.Println("built in: Docker Hub (registry-1, auth, production.cloudflare, production.cloudfront)")
		for _, a := range spec.Allow {
			fmt.Println(a)
		}
		return nil
	}
	if spec.ProjectDir != "" {
		return fmt.Errorf("%s is declared by %s/%s: edit the allow list there and run asb up", name, spec.ProjectDir, vm.ProjectFile)
	}
	for _, e := range entries {
		if _, err := vm.ParseAllow(e); err != nil {
			return err
		}
	}
	have := map[string]bool{}
	for _, a := range spec.Allow {
		have[a] = true
	}
	var out []string
	if *remove {
		drop := map[string]bool{}
		for _, e := range entries {
			drop[e] = true
		}
		for _, a := range spec.Allow {
			if !drop[a] {
				out = append(out, a)
			}
		}
	} else {
		out = append(out, spec.Allow...)
		for _, e := range entries {
			if !have[e] {
				have[e] = true
				out = append(out, e)
			}
		}
	}
	spec.Allow = out
	if err := spec.Save(); err != nil {
		return err
	}
	if err := applyProfile(spec); err != nil {
		return err
	}
	fmt.Printf("allow list of %s now has %d extra entries (applied)\n", name, len(out))
	return nil
}

// cmdAutonomy shows or sets the default autonomy level that asb run uses for a VM.
func cmdAutonomy(args []string) error {
	fs := flag.NewFlagSet("autonomy", flag.ExitOnError)
	name, rest, err := needName(fs, args)
	if err != nil {
		return err
	}
	fs.Parse(rest)
	spec, err := vm.Load(name)
	if err != nil {
		return fmt.Errorf("no VM named %q", name)
	}
	if fs.NArg() > 0 && spec.ProjectDir != "" {
		return fmt.Errorf("%s is declared by %s/%s: set autonomy there and run asb up", name, spec.ProjectDir, vm.ProjectFile)
	}
	if fs.NArg() == 0 {
		lvl := spec.Autonomy
		if lvl == "" {
			lvl = "ask"
		}
		fmt.Println(lvl)
		return nil
	}
	lvl := fs.Arg(0)
	if lvl == "" || !vm.ValidAutonomy(lvl) {
		return fmt.Errorf("unknown autonomy %q (known: %s)", lvl, strings.Join(vm.AutonomyLevels, ", "))
	}
	spec.Autonomy = lvl
	if err := spec.Save(); err != nil {
		return err
	}
	fmt.Printf("%s: asb run now defaults to autonomy %q\n", name, lvl)
	return nil
}

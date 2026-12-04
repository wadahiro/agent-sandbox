package vm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// projectEnv gives an isolated ASB_HOME and a project directory with the given asb.yaml.
func projectEnv(t *testing.T, yaml string) (root, dir string) {
	t.Helper()
	root = t.TempDir()
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	t.Setenv("ASB_HOME", filepath.Join(root, "state", "asb"))
	dir = filepath.Join(root, "asb", "proj")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ProjectFile), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, dir
}

func mkdirs(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProjectDefaultsComeFromTheDirectory(t *testing.T) {
	_, dir := projectEnv(t, "")
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "proj" || p.CPUs != 2 || p.MemoryGiB != 4 || p.DiskGiB != 40 || p.VMType != "vz" {
		t.Errorf("%+v", p.Declared)
	}
}

func TestProjectRejectsUnknownKeys(t *testing.T) {
	_, dir := projectEnv(t, "mount_ro: [/tmp]\n")
	if _, err := LoadProject(dir); err == nil || !strings.Contains(err.Error(), "mount_ro") {
		t.Fatalf("a misspelt key must fail loudly: %v", err)
	}
}

func TestProjectResolvesRelativeAndHomePaths(t *testing.T) {
	root, dir := projectEnv(t, "mounts: [../../work/app]\nmounts_ro: [../../ref]\n")
	mkdirs(t, filepath.Join(root, "work", "app"), filepath.Join(root, "ref"))
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []Mount{{Path: filepath.Join(root, "work", "app"), Writable: true}, {Path: filepath.Join(root, "ref")}}
	if len(p.Mounts) != 2 || p.Mounts[0] != want[0] || p.Mounts[1] != want[1] {
		t.Errorf("got %+v want %+v", p.Mounts, want)
	}
	if got := expandPath(dir, "~/x"); !filepath.IsAbs(got) || strings.Contains(got, "~") {
		t.Errorf("~ not expanded: %s", got)
	}
}

func TestProjectDirectoryMustNotBeMounted(t *testing.T) {
	root, dir := projectEnv(t, "mounts: [..]\n")
	if _, err := LoadProject(dir); err == nil {
		t.Error("a mount that contains the project directory must be refused")
	}
	if err := os.WriteFile(filepath.Join(dir, ProjectFile), []byte("mounts: ['.']\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProject(dir); err == nil {
		t.Error("mounting the project directory itself must be refused")
	}
	_ = root
}

func TestMountsMustNotContainAnotherVMsProjectDirectory(t *testing.T) {
	root, dir := projectEnv(t, "")
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.NewSpec(0).Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckMount(filepath.Join(root, "asb")); err == nil {
		t.Error("VM B must not be able to mount a directory that holds VM A's asb.yaml")
	}
	mkdirs(t, filepath.Join(root, "other"))
	if _, err := CheckMount(filepath.Join(root, "other")); err != nil {
		t.Errorf("unrelated directories stay mountable: %v", err)
	}
}

func TestProjectDirectoryMustNotLieInsideAnotherVMsMount(t *testing.T) {
	root, dir := projectEnv(t, "name: second\n")
	other := baseSpec()
	other.Name = "first"
	other.Mounts = []Mount{{Path: filepath.Join(root, "asb"), Writable: true}}
	if err := other.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProject(dir); err == nil {
		t.Error("a project directory visible through another VM's mount must be refused")
	}
}

func declared(t *testing.T, dir string) (Spec, Declared) {
	t.Helper()
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	return p.NewSpec(1), p.Declared
}

func TestPlanForClassifiesChanges(t *testing.T) {
	root, dir := projectEnv(t, "")
	mkdirs(t, filepath.Join(root, "a"), filepath.Join(root, "b"))
	stored, d := declared(t, dir)
	if got := PlanFor(stored, d).Change; got != Unchanged {
		t.Errorf("identical: %v", got)
	}
	cases := map[string]struct {
		edit func(*Declared)
		want Change
	}{
		"allow":      {func(d *Declared) { d.Allow = []string{`^github\.com$`} }, ProfileOnly},
		"autonomy":   {func(d *Declared) { d.Autonomy = "edits" }, ProfileOnly},
		"mount":      {func(d *Declared) { d.Mounts = []Mount{{Path: filepath.Join(root, "a"), Writable: true}} }, Restart},
		"mount mode": {func(d *Declared) { d.Mounts = []Mount{{Path: filepath.Join(root, "a")}} }, Restart},
		"forward":    {func(d *Declared) { d.Forwards = []Forward{{Guest: 8080, Host: 18080}} }, Restart},
		"cpus":       {func(d *Declared) { d.CPUs = 4 }, Restart},
		"memory":     {func(d *Declared) { d.MemoryGiB = 8 }, Restart},
		"disk":       {func(d *Declared) { d.DiskGiB = 80 }, Recreate},
		"vm type":    {func(d *Declared) { d.VMType = "qemu" }, Recreate},
	}
	for name, c := range cases {
		next := d
		c.edit(&next)
		if got := PlanFor(stored, next).Change; got != c.want {
			t.Errorf("%s: got %v want %v", name, got, c.want)
		}
	}
	// the strongest change wins, and order in the lists does not matter
	next := d
	next.Allow, next.DiskGiB = []string{`^x$`}, 80
	if got := PlanFor(stored, next).Change; got != Recreate {
		t.Errorf("combined: %v", got)
	}
	a, b := stored, d
	a.Allow, b.Allow = []string{`^a$`, `^b$`}, []string{`^b$`, `^a$`}
	if got := PlanFor(a, b).Change; got != Unchanged {
		t.Errorf("reordered allow list: %v", got)
	}
}

func TestNewForwardsAreOnlyTheAdditions(t *testing.T) {
	s := baseSpec()
	s.Forwards = []Forward{{Guest: 80, Host: 8080}}
	d := Declared{Forwards: []Forward{{Guest: 80, Host: 8080}, {Guest: 443, Host: 8443}}}
	got := NewForwards(s, d)
	if len(got) != 1 || got[0].Host != 8443 {
		t.Errorf("%+v", got)
	}
}

func TestLimaEditArgsSetOnlyWhatAsbYamlControls(t *testing.T) {
	s := baseSpec()
	s.Mounts = []Mount{{Path: "/work/a", Writable: true}, {Path: "/work/ref"}}
	s.Forwards = []Forward{{Guest: 443, Host: 443}}
	args, err := s.LimaEditArgs()
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, "\n")
	for _, want := range []string{
		`.mounts = [{"location":"/work/a","mountPoint":"/work/a","writable":true},{"location":"/work/ref","mountPoint":"/work/ref","writable":false}]`,
		`"guestPort":443,"hostPort":443,"hostIP":"0.0.0.0"`,
		`"guestPortRange":[1,65535],"ignore":true`,
		`.cpus = 2`, `.memory = "4GiB"`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s in\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "provision") {
		t.Error("the lockdown provision scripts must not be touched")
	}
	s.Mounts = nil
	args, _ = s.LimaEditArgs()
	if !strings.Contains(strings.Join(args, "\n"), ".mounts = []") {
		t.Error("no mounts must render as an empty list, not null")
	}
}

func TestRenamingAProjectVMIsDetected(t *testing.T) {
	_, dir := projectEnv(t, "name: first\n")
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.NewSpec(0).Save(); err != nil {
		t.Fatal(err)
	}
	if o, ok := OtherVMOfProject("second", p.Dir); !ok || o.Name != "first" {
		t.Errorf("a renamed VM must be found: %+v %v", o, ok)
	}
	if _, ok := OtherVMOfProject("first", p.Dir); ok {
		t.Error("the VM itself is not another VM")
	}
}

func TestInitProjectWritesALoadableFileAndNeverOverwrites(t *testing.T) {
	root, _ := projectEnv(t, "")
	mkdirs(t, filepath.Join(root, "app"))
	dir := filepath.Join(root, "asb", "fresh")
	path, err := InitProject(dir, "fresh", []string{filepath.Join(root, "app")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := LoadProject(dir)
	if err != nil || p.Name != "fresh" || len(p.Mounts) != 1 || !p.Mounts[0].Writable {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := InitProject(dir, "", nil, nil); err == nil {
		t.Error("an existing asb.yaml must not be overwritten")
	}
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), "# memory:") {
		t.Errorf("the commented options are missing:\n%s", b)
	}
}

func TestInitProjectRemovesAFileThatAsbUpWouldReject(t *testing.T) {
	root, _ := projectEnv(t, "")
	dir := filepath.Join(root, "asb", "bad")
	if _, err := InitProject(dir, "", []string{filepath.Join(root, "missing")}, nil); err == nil {
		t.Fatal("a mount that does not exist must be rejected")
	}
	if _, err := os.Stat(filepath.Join(dir, ProjectFile)); err == nil {
		t.Error("the rejected file must not be left behind")
	}
}

func TestUpstreamIsValidatedAndReachesTheProfile(t *testing.T) {
	for _, ok := range []string{"", "direct", "http://localhost:13128", "https://proxy.corp:8443", "socks5://127.0.0.1:1080", "http://user:pw@proxy:3128"} {
		if err := ValidateUpstream(ok); err != nil {
			t.Errorf("%q should be valid: %v", ok, err)
		}
	}
	for _, bad := range []string{"localhost:13128", "ftp://proxy:21", "http://", "proxy"} {
		if ValidateUpstream(bad) == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
	if err := ValidateUpstream("ftp://u:secret@proxy"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("a password must not appear in the error: %v", err)
	}
	_, dir := projectEnv(t, "upstream: http://localhost:13128\n")
	stored, d := declared(t, dir)
	if stored.Upstream != "http://localhost:13128" {
		t.Fatalf("not applied: %q", stored.Upstream)
	}
	pc, err := stored.Profile()
	if err != nil || pc.Upstream == nil || pc.Upstream.Proxy != "http://localhost:13128" {
		t.Fatalf("profile upstream: %+v %v", pc.Upstream, err)
	}
	if pc, _ := baseSpec().Profile(); pc.Upstream != nil {
		t.Error("without upstream the profile must keep the proxy's global setting")
	}
	d.Upstream = "direct"
	if got := PlanFor(stored, d).Change; got != ProfileOnly {
		t.Errorf("changing the upstream only reloads the proxy: %v", got)
	}
}

func TestToolsDefaultToTheKnownOnesAndCanBeEmptied(t *testing.T) {
	cases := map[string][]string{
		"":                    {"ast-grep", "mise"},
		"tools: []\n":         {},
		"tools: [mise]\n":     {"mise"},
		"tools: [ast-grep]\n": {"ast-grep"},
	}
	for yaml, want := range cases {
		_, dir := projectEnv(t, yaml)
		p, err := LoadProject(dir)
		if err != nil {
			t.Fatalf("%q: %v", yaml, err)
		}
		if strings.Join(p.Tools, ",") != strings.Join(want, ",") {
			t.Errorf("%q: got %v want %v", yaml, p.Tools, want)
		}
	}
	_, dir := projectEnv(t, "tools: [claude]\n")
	if _, err := LoadProject(dir); err == nil {
		t.Error("claude and codex are not tools: they belong to asb install and asb login")
	}
}

func TestMountCanAppearAtAnotherPathInTheVM(t *testing.T) {
	root, dir := projectEnv(t, "mounts: ['../../repo:/home/dev.guest/.m2/repository', '../../plain']\nmounts_ro: ['../../ro:/mnt/ro']\n")
	mkdirs(t, filepath.Join(root, "repo"), filepath.Join(root, "plain"), filepath.Join(root, "ro"))
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := p.Mounts
	if len(m) != 3 || m[0].Path != filepath.Join(root, "repo") || m[0].MountPoint() != "/home/dev.guest/.m2/repository" || m[0].SamePath() {
		t.Fatalf("%+v", m)
	}
	if m[1].MountPoint() != filepath.Join(root, "plain") || !m[1].SamePath() || m[2].Writable || m[2].MountPoint() != "/mnt/ro" {
		t.Fatalf("%+v", m)
	}
	s := p.NewSpec(0)
	y, err := s.LimaYAML()
	if err != nil || !strings.Contains(string(y), `mountPoint: "/home/dev.guest/.m2/repository"`) || !strings.Contains(string(y), `location: "`+filepath.Join(root, "repo")+`"`) {
		t.Errorf("the Lima definition must mount the host path at the guest path (%v)", err)
	}
	args, _ := s.LimaEditArgs()
	if !strings.Contains(strings.Join(args, "\n"), `"location":"`+filepath.Join(root, "repo")+`","mountPoint":"/home/dev.guest/.m2/repository"`) {
		t.Errorf("limactl edit must carry the guest path:\n%v", args)
	}
}

func TestChangingOnlyTheGuestPathRestartsTheVM(t *testing.T) {
	root, dir := projectEnv(t, "mounts: ['../../repo:/mnt/a']\n")
	mkdirs(t, filepath.Join(root, "repo"))
	stored, d := declared(t, dir)
	d.Mounts = []Mount{{Path: filepath.Join(root, "repo"), Writable: true, At: "/mnt/b"}}
	if got := PlanFor(stored, d).Change; got != Restart {
		t.Errorf("got %v", got)
	}
}

func TestGuestPathsThatCouldHideTheLockdownAreRefused(t *testing.T) {
	for _, ok := range []string{"/home/dev.guest/.m2/repository", "/mnt/x", "/opt/tools", "/srv/data", "/Users/me/proj"} {
		if err := CheckGuestPath(ok); err != nil {
			t.Errorf("%q should be allowed: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "relative/path", "/", "/etc/sudoers.d", "/usr/local/bin", "/var/lib", "/root", "/home", "/home/dev.guest", "/mnt/../etc", "/mnt/x/./y", "/proc/1"} {
		if CheckGuestPath(bad) == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestTwoMountsMustNotShareAMountPoint(t *testing.T) {
	root, dir := projectEnv(t, "mounts: ['../../a:/mnt/x', '../../b:/mnt/x']\n")
	mkdirs(t, filepath.Join(root, "a"), filepath.Join(root, "b"))
	if _, err := LoadProject(dir); err == nil {
		t.Error("two mounts at the same path in the VM must be refused")
	}
}

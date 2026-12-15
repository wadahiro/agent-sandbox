package vm

import (
	"encoding/json"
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
		"allow":    {func(d *Declared) { d.Allow = []string{`^github\.com$`} }, ProfileOnly},
		"autonomy": {func(d *Declared) { d.Autonomy = "edits" }, ProfileOnly},
		"claude settings": {func(d *Declared) {
			d.ClaudeSettings = map[string]any{"attribution": map[string]any{"commit": ""}}
		}, ProfileOnly},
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
	for _, l := range strings.Split(joined, "\n") {
		if strings.Contains(l, ".provision") && !strings.HasPrefix(l, ".provision[5] =") && !strings.HasPrefix(l, ".provision[6] =") {
			t.Errorf("only the cache-trim and packages provision entries may be set, the lockdown scripts must not be touched: %.60s", l)
		}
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

const litellmYAML = `providers:
  litellm:
    base_url: http://Gateway.Example.com
    key_file: ~/litellm.key
    proxy: http://localhost:11081
    env: {ANTHROPIC_DEFAULT_SONNET_MODEL: team-sonnet}
`

func TestProviderIsResolvedAndDefaultsToSaaS(t *testing.T) {
	_, dir := projectEnv(t, litellmYAML)
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	pv := p.Providers["litellm"]
	home, _ := os.UserHomeDir()
	if pv.BaseURL != "http://gateway.example.com" || pv.Host != "gateway.example.com" || pv.KeyFile != filepath.Join(home, "litellm.key") ||
		pv.Proxy != "http://localhost:11081" || pv.Env["ANTHROPIC_DEFAULT_SONNET_MODEL"] != "team-sonnet" {
		t.Errorf("%+v", pv)
	}
	if strings.Join(pv.Paths, " ") != "/v1/messages /v1/messages/count_tokens" {
		t.Errorf("a gateway's admin API must stay closed by default: %v", pv.Paths)
	}
	if p.DefaultProvider != SaaS {
		t.Errorf("default provider %q", p.DefaultProvider)
	}
}

func TestProviderMistakesAreRefused(t *testing.T) {
	for name, c := range map[string]struct{ yaml, want string }{
		"https":        {"providers:\n  g: {base_url: 'https://gw.example.com', key_file: /k}\n", "https gateways are not supported"},
		"path":         {"providers:\n  g: {base_url: 'http://gw.example.com/anthropic', key_file: /k}\n", "only http://HOST"},
		"port":         {"providers:\n  g: {base_url: 'http://gw.example.com:8080', key_file: /k}\n", "only port 80"},
		"ip":           {"providers:\n  g: {base_url: 'http://10.1.2.3', key_file: /k}\n", "not an IP address"},
		"no key":       {"providers:\n  g: {base_url: 'http://gw.example.com'}\n", "key_file is required"},
		"saas name":    {"providers:\n  saas: {base_url: 'http://gw.example.com', key_file: /k}\n", "provider name"},
		"bad name":     {"providers:\n  Bad_Name: {base_url: 'http://gw.example.com', key_file: /k}\n", "provider name"},
		"proxy direct": {"providers:\n  g: {base_url: 'http://gw.example.com', key_file: /k, proxy: direct}\n", "must be a proxy URL"},
		"bad path":     {"providers:\n  g: {base_url: 'http://gw.example.com', key_file: /k, paths: ['/v1/../key']}\n", "without '..'"},
		"unknown key":  {"providers:\n  g: {base_url: 'http://gw.example.com', key_file: /k, token: x}\n", "token"},
		"undeclared":   {"default_provider: nope\n", "not declared"},
		"same host": {"providers:\n  a: {base_url: 'http://gw.example.com', key_file: /k}\n  b: {base_url: 'http://GW.example.com', key_file: /k}\n",
			"same host"},
	} {
		_, dir := projectEnv(t, c.yaml)
		if _, err := LoadProject(dir); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, c.want)
		}
	}
}

func TestProviderKeyFileMustNotBeInsideAMount(t *testing.T) {
	root, dir := projectEnv(t, "")
	repo := filepath.Join(root, "repo")
	mkdirs(t, repo)
	yaml := "mounts: [" + repo + "]\nproviders:\n  g: {base_url: 'http://gw.example.com', key_file: " + repo + "/secrets/key}\n"
	if err := os.WriteFile(filepath.Join(dir, ProjectFile), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProject(dir); err == nil || !strings.Contains(err.Error(), "the VM could read it") {
		t.Errorf("got %v", err)
	}
}

func TestChangingProvidersOnlyReloadsTheProxy(t *testing.T) {
	_, dir := projectEnv(t, "")
	stored, d := declared(t, dir)
	d.Providers = map[string]Provider{"litellm": {BaseURL: "http://gw.example.com", Host: "gw.example.com", KeyFile: "/k", Paths: DefaultProviderPaths}}
	if p := PlanFor(stored, d); p.Change != ProfileOnly {
		t.Errorf("new provider: %+v", p)
	}
	stored.Apply(d)
	if p := PlanFor(stored, d); p.Change != Unchanged {
		t.Errorf("after applying: %+v", p)
	}
	d.DefaultProvider = "litellm"
	if p := PlanFor(stored, d); p.Change != ProfileOnly {
		t.Errorf("default provider: %+v", p)
	}
	// a VM stored before providers existed has no default and reads as SaaS
	old, d2 := declared(t, dir)
	old.DefaultProvider = ""
	if p := PlanFor(old, d2); p.Change != Unchanged {
		t.Errorf("old VM: %+v", p)
	}
}

func TestProviderReachesTheProfileAlongsideSaaS(t *testing.T) {
	_, dir := projectEnv(t, litellmYAML)
	s, _ := declared(t, dir)
	s.Agents = map[string]AgentState{"claude": {Installed: true, LoggedIn: true}}
	for _, open := range []string{"", "claude"} { // the login profile keeps the gateway's rule too
		s.LoginWindow = open
		pc, err := s.Profile()
		if err != nil {
			t.Fatal(err)
		}
		var gw, saas int
		for _, in := range pc.Inject {
			switch in.Host {
			case "gateway.example.com":
				gw++
				if in.Scheme != "http" || in.Port != 80 || in.Token.Kind != "bearer-file" || in.Token.Path != s.Providers["litellm"].KeyFile ||
					!strings.HasSuffix(in.DummyFile, "provider-litellm-dummy") || len(in.Paths) != 2 {
					t.Errorf("rule: %+v", in)
				}
			case "api.anthropic.com":
				saas++
			}
		}
		wantSaaS := 1
		if open != "" {
			wantSaaS = 0
		}
		if gw != 1 || saas != wantSaaS {
			t.Errorf("login window %q: gateway rules %d, SaaS rules %d", open, gw, saas)
		}
		if len(pc.Chain) != 1 || pc.Chain[0].Host != `^gateway\.example\.com$` || pc.Chain[0].Proxy != "http://localhost:11081" {
			t.Errorf("chain: %+v", pc.Chain)
		}
	}
	// without a proxy of its own the provider follows the VM's upstream
	_, dir2 := projectEnv(t, "providers:\n  g: {base_url: 'http://gw.example.com', key_file: /k}\n")
	s2, _ := declared(t, dir2)
	if pc, _ := s2.Profile(); len(pc.Chain) != 0 || len(pc.Inject) != 1 {
		t.Errorf("%+v", pc)
	}
}

func TestProviderEnvIsValidatedAndReserved(t *testing.T) {
	_, dir := projectEnv(t, "providers:\n  g:\n    base_url: http://gw.example.com\n    key_file: /k\n    env:\n      CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY: '1'\n      ANTHROPIC_SMALL_FAST_MODEL: small\n")
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Providers["g"].Env; got["CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY"] != "1" || got["ANTHROPIC_SMALL_FAST_MODEL"] != "small" {
		t.Errorf("%v", got)
	}
	for name, c := range map[string]struct{ env, want string }{
		"the dummy key":    {"ANTHROPIC_AUTH_TOKEN: x", "managed by asb"},
		"api key":          {"ANTHROPIC_API_KEY: x", "managed by asb"},
		"the gateway":      {"ANTHROPIC_BASE_URL: http://evil.example.com", "set from base_url"},
		"config dir":       {"CLAUDE_CONFIG_DIR: /tmp/x", "managed by asb"},
		"a proxy":          {"HTTPS_PROXY: http://evil.example.com", "managed by asb"},
		"the loader":       {"LD_PRELOAD: /tmp/x.so", "how programs are loaded"},
		"node options":     {"NODE_OPTIONS: --require=/tmp/x.js", "how programs are loaded"},
		"lower case":       {"foo: x", "not a variable name"},
		"a multi-line one": {"FOO: \"a\\nb\"", "one line"},
	} {
		_, dir := projectEnv(t, "providers:\n  g:\n    base_url: http://gw.example.com\n    key_file: /k\n    env: {"+c.env+"}\n")
		if _, err := LoadProject(dir); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, c.want)
		}
	}
}

// Model names are Claude Code's business, not asb.yaml's: they go through env like any other variable.
func TestProviderHasNoModelsKey(t *testing.T) {
	_, dir := projectEnv(t, "providers:\n  g: {base_url: 'http://gw.example.com', key_file: /k, models: {sonnet: x}}\n")
	if _, err := LoadProject(dir); err == nil || !strings.Contains(err.Error(), "models") {
		t.Errorf("got %v", err)
	}
}

func TestFSCacheTrimIsOffByDefaultAndNeedsARestart(t *testing.T) {
	_, dir := projectEnv(t, "name: p\nfs_cache_trim: 10m\n")
	p, err := LoadProject(dir)
	if err != nil || p.FSCacheTrimSec != 600 {
		t.Fatalf("%+v %v", p.Declared, err)
	}
	stored := p.NewSpec(0)
	if PlanFor(stored, p.Declared).Change != Unchanged {
		t.Error("same declaration")
	}
	off := p.Declared
	off.FSCacheTrimSec = 0
	if pl := PlanFor(stored, off); pl.Change != Restart {
		t.Errorf("%+v", pl)
	}
	for _, bad := range []string{"fs_cache_trim: soon\n", "fs_cache_trim: 5s\n"} {
		_, d := projectEnv(t, "name: p\n"+bad)
		if _, err := LoadProject(d); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	y, err := stored.LimaYAML()
	if err != nil || !strings.Contains(string(y), "secs=600") {
		t.Errorf("the timer script is part of a new VM's definition: %v", err)
	}
	stored.FSCacheTrimSec = 0
	y, _ = stored.LimaYAML()
	if !strings.Contains(string(y), "secs=0") {
		t.Error("with no interval the script removes the timer")
	}
}

func TestClaudeSettingsAreReadAndDoNotLookChangedAfterAJSONRoundTrip(t *testing.T) {
	_, dir := projectEnv(t, "claude_settings:\n  attribution: {commit: \"\", pr: \"\"}\n  cleanupPeriodDays: 7\n")
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.ClaudeSettings["cleanupPeriodDays"] != 7 {
		t.Fatalf("%v", p.ClaudeSettings)
	}
	// the spec is stored as JSON, where 7 comes back as a float64: that must not count as an edit at every "asb up"
	b, _ := json.Marshal(p.NewSpec(1))
	var stored Spec
	if err := json.Unmarshal(b, &stored); err != nil {
		t.Fatal(err)
	}
	if got := PlanFor(stored, p.Declared).Change; got != Unchanged {
		t.Fatalf("an unchanged claude_settings is seen as %v", got)
	}
}

func TestPackagesNeedARestartAndOnlyAptNamesPass(t *testing.T) {
	_, dir := projectEnv(t, "name: p\npackages: [libxml2-utils, jq]\nmise_tools: [yq, node@22]\n")
	p, err := LoadProject(dir)
	if err != nil || len(p.Packages) != 2 || len(p.MiseTools) != 2 {
		t.Fatalf("%+v %v", p.Declared, err)
	}
	stored := p.NewSpec(0)
	if PlanFor(stored, p.Declared).Change != Unchanged {
		t.Error("same declaration")
	}
	if !stored.PackagesPending() {
		t.Error("nothing is installed yet, so the archives must be opened at the next start")
	}
	stored.PackagesDone = []string{"libxml2-utils", "jq", "removed-later"}
	if stored.PackagesPending() {
		t.Error("a package taken out of the list must not keep the window opening")
	}
	more := p.Declared
	more.Packages = append([]string{"yq"}, more.Packages...)
	if pl := PlanFor(stored, more); pl.Change != Restart {
		t.Errorf("%+v", pl)
	}
	for _, bad := range []string{`["a;b"]`, `["$(id)"]`, `["Foo"]`, `["-y"]`} {
		_, d := projectEnv(t, "name: p\npackages: "+bad+"\n")
		if _, err := LoadProject(d); err == nil {
			t.Errorf("packages %s must be refused", bad)
		}
		_, d = projectEnv(t, "name: p\nmise_tools: "+bad+"\n")
		if _, err := LoadProject(d); err == nil && bad != `["Foo"]` {
			t.Errorf("mise_tools %s must be refused", bad)
		}
	}
	y, err := stored.LimaYAML()
	if err != nil || !strings.Contains(string(y), `want="libxml2-utils jq"`) {
		t.Errorf("the install script is part of a new VM's definition: %v", err)
	}
	args, err := stored.LimaEditArgs()
	if err != nil || !strings.Contains(strings.Join(args, "\n"), ".provision[6] =") {
		t.Errorf("an existing VM gets the script by limactl edit: %v", err)
	}
}

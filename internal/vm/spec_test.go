package vm

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/wadahiro/agent-sandbox/internal/proxy"
	"gopkg.in/yaml.v3"
)

func baseSpec() Spec {
	return Spec{Name: "dev", Slot: 2, CPUs: 2, MemoryGiB: 4, DiskGiB: 30, HostGateway: DefaultGateway, Ports: PortsFor(2)}
}

func TestValidateName(t *testing.T) {
	for _, ok := range []string{"dev", "a", "my-project1"} {
		if err := ValidateName(ok); err != nil {
			t.Errorf("%q should be valid: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "Dev", "1abc", "a b", "../x", "a/b", "a_b", strings.Repeat("a", 40), "-a"} {
		if ValidateName(bad) == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestPortsDoNotOverlapEachOtherOrTheSpikePorts(t *testing.T) {
	seen := map[int]bool{18853: true, 18888: true, 18889: true, 18890: true, 18891: true}
	for slot := 0; slot < MaxVMs; slot++ {
		for _, p := range PortsFor(slot).All() {
			if seen[p] {
				t.Fatalf("port %d (slot %d) overlaps", p, slot)
			}
			seen[p] = true
		}
	}
}

func TestAllocateSlotSkipsUsedSlots(t *testing.T) {
	s, err := AllocateSlot(map[int]bool{0: true, 1: true})
	if err != nil || s < 2 {
		t.Fatalf("slot=%d err=%v", s, err)
	}
}

func parse(t *testing.T, y []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal(y, &m); err != nil {
		t.Fatalf("generated Lima YAML is not valid YAML: %v\n%s", err, y)
	}
	return m
}

func TestLimaYAMLIsValidAndLocksTheVMDown(t *testing.T) {
	y, err := baseSpec().LimaYAML()
	if err != nil {
		t.Fatal(err)
	}
	m := parse(t, y)
	if m["vmType"] != "vz" {
		t.Errorf("vmType = %v", m["vmType"])
	}
	prov := m["provision"].([]any)
	if len(prov) != PackagesProvisionIndex+1 {
		t.Fatalf("provision entries = %d", len(prov))
	}
	lock := prov[0].(map[string]any)
	if lock["mode"] != "system" {
		t.Error("the lockdown must be the first provision and run as root")
	}
	script := lock["script"].(string)
	for _, want := range []string{
		"/etc/sudoers.d/99-asb-deny", "ALL, !root ALL=(ALL:ALL) !ALL", "visudo -cf", "asb-egress.service",
		"Before=network-pre.target systemd-user-sessions.service", "iptables -P OUTPUT DROP", "ip6tables -P OUTPUT DROP",
		"--to-destination $GW:19121", "--to-destination $GW:19122", "--to-destination $GW:19123", "GW=192.168.5.2",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("lockdown script is missing %q", want)
		}
	}
	// DROP must be set before the rules are flushed (fail closed)
	if strings.Index(script, "iptables -P OUTPUT DROP") > strings.Index(script, "iptables -F OUTPUT") {
		t.Error("the default policy must become DROP before the chains are flushed")
	}
	if strings.Contains(script, "\n/usr/local/sbin/asb-egress\n") {
		t.Error("the lockdown step must only enable the egress unit; the rules are applied by the steps after it")
	}
	if e := prov[1].(map[string]any)["script"].(string); !strings.Contains(e, "asb-egress bootstrap") || !strings.Contains(e, "/var/lib/asb-bootstrapped") {
		t.Error("before the bootstrap, and only until it has finished once, the rules apply in bootstrap mode")
	}
	if !strings.Contains(prov[2].(map[string]any)["script"].(string), "/var/lib/asb-bootstrapped") {
		t.Error("the bootstrap must run only once")
	}
	if !strings.Contains(prov[3].(map[string]any)["script"].(string), "/usr/local/sbin/asb-egress") {
		t.Error("the final egress rules must be applied right after the bootstrap")
	}
	if prov[4].(map[string]any)["mode"] != "user" {
		t.Error("rootless Docker setup must run as the user")
	}
	if strings.Contains(string(y), "template:") || strings.Contains(string(y), "guestSocket") {
		t.Error("the definition must be self-contained and must not forward any guest socket (such as the Docker socket) to the host")
	}
}

func TestLimaYAMLMountsAndForwards(t *testing.T) {
	s := baseSpec()
	y, _ := s.LimaYAML()
	if m := parse(t, y); len(m["mounts"].([]any)) != 0 {
		t.Error("a VM without mounts must not mount anything (the default Lima template mounts the home directory)")
	}
	s.Mounts = []Mount{{Path: "/work/p", Writable: true}, {Path: "/refs/x", Writable: false}}
	s.Forwards = []Forward{{Guest: 443, Host: 8443}}
	y, err := s.LimaYAML()
	if err != nil {
		t.Fatal(err)
	}
	m := parse(t, y)
	mounts := m["mounts"].([]any)
	if len(mounts) != 2 || mounts[0].(map[string]any)["writable"] != true || mounts[1].(map[string]any)["writable"] != false {
		t.Errorf("mounts = %v", mounts)
	}
	pf := m["portForwards"].([]any)
	last := pf[len(pf)-1].(map[string]any)
	if last["ignore"] != true {
		t.Error("the last port forward rule must ignore every other port")
	}
	first := pf[0].(map[string]any)
	if first["hostIP"] != "127.0.0.1" || first["hostPort"] != 8443 {
		t.Errorf("declared forward = %v", first)
	}
}

func TestSpecValidation(t *testing.T) {
	s := baseSpec()
	s.Forwards = []Forward{{Guest: 443, Host: 0}}
	if s.Validate() == nil {
		t.Error("host port 0 must be rejected")
	}
	s = baseSpec()
	s.HostGateway = "not-an-ip"
	if s.Validate() == nil {
		t.Error("bad gateway accepted")
	}
}

func TestCheckMountRefusesDangerousPaths(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ASB_HOME", filepath.Join(root, "state", "asb"))
	os.MkdirAll(filepath.Join(root, "state", "asb"), 0o700)
	proj := filepath.Join(root, "proj")
	os.MkdirAll(proj, 0o755)
	if _, err := CheckMount(proj); err != nil {
		t.Errorf("a project directory must be allowed: %v", err)
	}
	for name, p := range map[string]string{
		"relative path":           "proj",
		"root":                    "/",
		"parent of the state dir": root,
		"the state dir itself":    filepath.Join(root, "state", "asb"),
		"not a directory":         filepath.Join(root, "nope"),
	} {
		if _, err := CheckMount(p); err == nil {
			t.Errorf("%s: %q should be refused", name, p)
		}
	}
	if h, err := os.UserHomeDir(); err == nil {
		if _, err := CheckMount(h); err == nil {
			t.Error("the home directory must be refused")
		}
	}
}

func TestParseAllowAndProfile(t *testing.T) {
	a, err := ParseAllow(`^github\.com$:443,80`)
	if err != nil || a.Host != `^github\.com$` || len(a.Ports) != 2 {
		t.Fatalf("%+v %v", a, err)
	}
	if a, _ := ParseAllow(`^x\.test$`); len(a.Ports) != 0 {
		t.Error("no ports means the proxy default")
	}
	if _, err := ParseAllow(`(`); err == nil {
		t.Error("bad regex accepted")
	}
	s := baseSpec()
	s.Allow = []string{`^extra\.test$`}
	p, err := s.Profile()
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "dev" || p.Listen != "127.0.0.1:19120" || p.Transparent.DNSListen != "127.0.0.1:19123" || len(p.Allow) != len(BaseAllow)+1 {
		t.Errorf("profile = %+v", p)
	}
}

func TestSaveLoadAndOnlyManagedVMsAreVisible(t *testing.T) {
	t.Setenv("ASB_HOME", t.TempDir())
	s := baseSpec()
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	got, err := Load("dev")
	if err != nil || got.Slot != 2 || got.Ports.TLS != 19121 {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := Load("someone-elses-vm"); err == nil {
		t.Error("a VM without state must not be loadable")
	}
	if _, err := Load("../../etc"); err == nil {
		t.Error("path traversal in a name must be rejected")
	}
	used, _ := UsedSlots()
	if !used[2] {
		t.Error("slot 2 should be reported as used")
	}
	if err := Remove("dev"); err != nil {
		t.Fatal(err)
	}
	if l, _ := List(); len(l) != 0 {
		t.Error("removed VM still listed")
	}
}

func TestVMTypeSelectsTheMountType(t *testing.T) {
	s := baseSpec()
	y, _ := s.LimaYAML()
	m := parse(t, y)
	if m["vmType"] != "vz" || m["mountType"] != "virtiofs" {
		t.Errorf("default = %v / %v", m["vmType"], m["mountType"])
	}
	s.VMType = "qemu"
	y, err := s.LimaYAML()
	if err != nil {
		t.Fatal(err)
	}
	m = parse(t, y)
	if m["vmType"] != "qemu" || m["mountType"] != "reverse-sshfs" {
		t.Errorf("qemu = %v / %v", m["vmType"], m["mountType"])
	}
	s.VMType = "xen"
	if s.Validate() == nil {
		t.Error("an unknown VM type was accepted")
	}
}

func TestPrivilegedHostPortsUseTheWildcardAddress(t *testing.T) {
	s := baseSpec()
	s.Forwards = []Forward{{Guest: 443, Host: 443}, {Guest: 80, Host: 80}, {Guest: 3000, Host: 8080}}
	if err := s.Validate(); err != nil {
		t.Fatalf("privileged host ports must be allowed: %v", err)
	}
	y, err := s.LimaYAML()
	if err != nil {
		t.Fatal(err)
	}
	pf := parse(t, y)["portForwards"].([]any)
	want := map[int]string{443: "0.0.0.0", 80: "0.0.0.0", 8080: "127.0.0.1"}
	for _, e := range pf[:3] {
		m := e.(map[string]any)
		if got := want[m["hostPort"].(int)]; m["hostIP"] != got {
			t.Errorf("host port %v listens on %v, want %v", m["hostPort"], m["hostIP"], got)
		}
	}
	if !s.Forwards[0].ExposesLAN() || s.Forwards[2].ExposesLAN() {
		t.Error("ExposesLAN must be true only for privileged host ports")
	}
}

func TestCheckForwardsFree(t *testing.T) {
	t.Setenv("ASB_HOME", t.TempDir())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	busy := l.Addr().(*net.TCPAddr).Port

	s := baseSpec()
	s.Forwards = []Forward{{Guest: 443, Host: busy}}
	if err := CheckForwardsFree(s); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Errorf("a port in use on the host must be refused: %v", err)
	}

	// a port forwarded by another asb VM must be refused, naming that VM
	other := baseSpec()
	other.Name, other.Slot = "other", 3
	other.Forwards = []Forward{{Guest: 443, Host: 28443}}
	if err := other.Save(); err != nil {
		t.Fatal(err)
	}
	s.Forwards = []Forward{{Guest: 443, Host: 28443}}
	if err := CheckForwardsFree(s); err == nil || !strings.Contains(err.Error(), `"other"`) {
		t.Errorf("a port owned by another VM must be refused: %v", err)
	}
	// a free port is fine, and a VM does not conflict with itself
	s.Forwards = []Forward{{Guest: 443, Host: 28444}}
	if err := CheckForwardsFree(s); err != nil {
		t.Errorf("free port refused: %v", err)
	}
	other.Forwards = nil
	s.Name = "other"
	s.Forwards = []Forward{{Guest: 443, Host: 28443}}
	if err := CheckForwardsFree(s); err != nil {
		t.Errorf("a VM must not conflict with itself: %v", err)
	}
}

func TestProfileInjectsOnlyForLoggedInAgents(t *testing.T) {
	t.Setenv("ASB_HOME", "/asb")
	s := baseSpec()
	p, err := s.Profile()
	if err != nil || len(p.Inject) != 0 {
		t.Fatalf("a VM without agents must inject nothing: %+v %v", p.Inject, err)
	}
	s.Agents = map[string]AgentState{"claude": {Installed: true, LoggedIn: true}, "codex": {Installed: true}}
	p, _ = s.Profile()
	if len(p.Inject) != 1 || p.Inject[0].Host != "api.anthropic.com" || p.Inject[0].Token.Kind != "claude-oauth" {
		t.Fatalf("claude rule = %+v", p.Inject)
	}
	if p.Inject[0].Token.Path != "/asb/keeper/dev/claude-creds.json" || p.Inject[0].DummyFile != "/asb/keeper/dev/claude-dummy" {
		t.Errorf("paths = %q %q", p.Inject[0].Token.Path, p.Inject[0].DummyFile)
	}
	s.Agents["codex"] = AgentState{Installed: true, LoggedIn: true}
	p, _ = s.Profile()
	if len(p.Inject) != 2 || p.Inject[1].Host != "chatgpt.com" || p.Inject[1].Token.Kind != "bearer-file" {
		t.Fatalf("codex rule = %+v", p.Inject)
	}
	for _, in := range p.Inject {
		if len(in.Paths) == 0 || in.Scheme != "https" {
			t.Errorf("rule %+v must be https with an explicit path list", in)
		}
	}
}

func TestLoginWindowProfileOpensLoginHostsAndInjectsNothing(t *testing.T) {
	s := baseSpec()
	s.Agents = map[string]AgentState{"claude": {Installed: true, LoggedIn: true}, "codex": {Installed: true, LoggedIn: true}}
	s.LoginWindow = "codex"
	p, err := s.Profile()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Inject) != 0 {
		t.Fatal("no credential may be injected while a login window is open")
	}
	hosts := map[string]bool{}
	for _, a := range p.Allow {
		hosts[a.Host] = true
	}
	for _, h := range []string{`^auth\.openai\.com$`, `^chatgpt\.com$`} {
		if !hosts[h] {
			t.Errorf("the codex login needs %s", h)
		}
	}
	if hosts[`^platform\.claude\.com$`] {
		t.Error("only the hosts of the agent being logged in may be opened")
	}
	s.LoginWindow = "nonsense"
	if _, err := s.Profile(); err == nil {
		t.Error("an unknown agent must be refused")
	}
}

func TestAllowPresetsParse(t *testing.T) {
	for name, entries := range AllowPresets {
		for _, e := range entries {
			if _, err := ParseAllow(e); err != nil {
				t.Errorf("preset %s: %v", name, err)
			}
		}
	}
}

// runEgress runs the rendered egress script with fake iptables binaries and returns the rules it would have set.
func runEgress(t *testing.T, args ...string) string {
	t.Helper()
	script, err := render("egress.sh.tmpl", baseSpec())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "rules")
	for _, cmd := range []string{"iptables", "ip6tables"} {
		fake := "#!/bin/sh\necho \"" + cmd + " $*\" >> " + log + "\n"
		if err := os.WriteFile(filepath.Join(dir, cmd), []byte(fake), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sh := filepath.Join(dir, "egress.sh")
	if err := os.WriteFile(sh, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", append([]string{sh}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("egress script failed: %v\n%s", err, out)
	}
	b, _ := os.ReadFile(log)
	return string(b)
}

func TestEgressScriptExemptsRootExceptInBootstrapMode(t *testing.T) {
	final := runEgress(t)
	if n := strings.Count(final, "--uid-owner 0"); n != 3 {
		t.Errorf("final rules must exempt root in the nat table, the filter table and for IPv6 (got %d):\n%s", n, final)
	}
	boot := runEgress(t, "bootstrap")
	if strings.Contains(boot, "--uid-owner 0") {
		t.Errorf("bootstrap mode must not exempt root anywhere:\n%s", boot)
	}
	for _, want := range []string{"-P OUTPUT DROP", "--to-destination 192.168.5.2:19121", "-j REJECT"} {
		if !strings.Contains(boot, want) {
			t.Errorf("bootstrap mode must still lock the VM down, missing %q", want)
		}
	}
}

func TestBootstrapHostsAreInTheProfileOnlyWhileTheWindowIsOpen(t *testing.T) {
	s := baseSpec()
	has := func(pc proxy.ProfileConfig, host string, port int) bool {
		for _, a := range pc.Allow {
			if a.Host == host {
				for _, p := range a.Ports {
					if p == port {
						return true
					}
				}
			}
		}
		return false
	}
	closed, err := s.Profile()
	if err != nil || has(closed, `^archive\.ubuntu\.com$`, 80) || has(closed, `^get\.docker\.com$`, 443) {
		t.Fatalf("a normal profile must not allow the installation hosts (%v)", err)
	}
	s.BootstrapOpen = true
	open, err := s.Profile()
	if err != nil {
		t.Fatal(err)
	}
	for host, port := range map[string]int{`^archive\.ubuntu\.com$`: 80, `^security\.ubuntu\.com$`: 80, `^ports\.ubuntu\.com$`: 80, `^get\.docker\.com$`: 443, `^download\.docker.com$`: 443} {
		if host == `^download\.docker.com$` {
			host = `^download\.docker\.com$`
		}
		if !has(open, host, port) {
			t.Errorf("the open window must allow %s:%d", host, port)
		}
	}
	if has(open, `^archive\.ubuntu\.com$`, 443) {
		t.Error("the Ubuntu archives are plain HTTP; 443 stays closed")
	}
}

func TestANewVMStartsWithAPendingBootstrap(t *testing.T) {
	_, dir := projectEnv(t, "")
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s := p.NewSpec(0); !s.BootstrapPending || s.BootstrapOpen {
		t.Errorf("pending=%v open=%v", s.BootstrapPending, s.BootstrapOpen)
	}
}

func TestMisePresetCoversTheHostsMiseAsksForJava(t *testing.T) {
	for _, host := range []string{"mise.jdx.dev", "mise-versions.jdx.dev", "mise-java.jdx.dev"} {
		found := false
		for _, e := range AllowPresets["mise"] {
			a, err := ParseAllow(e)
			if err != nil {
				t.Fatal(err)
			}
			if regexp.MustCompile(a.Host).MatchString(host) {
				found = true
			}
		}
		if !found {
			t.Errorf("the mise preset must allow %s", host)
		}
	}
}

func TestProviderProfileIsAcceptedByTheProxy(t *testing.T) {
	_, dir := projectEnv(t, litellmYAML)
	s, _ := declared(t, dir)
	s.Slot, s.Ports = 2, PortsFor(2)
	pc, err := s.Profile()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &proxy.Config{CA: proxy.CAConfig{Dir: t.TempDir()}, Profiles: []proxy.ProfileConfig{pc}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the proxy would refuse the profile asb writes: %v", err)
	}
}

// Package vm describes an asb sandbox VM and renders its Lima definition.
package vm

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"text/template"
	"time"

	"github.com/wadahiro/agent-sandbox/internal/home"
	"github.com/wadahiro/agent-sandbox/internal/keeper"
	"github.com/wadahiro/agent-sandbox/internal/proxy"
)

//go:embed templates/*
var tplFS embed.FS

const (
	// InstancePrefix is prepended to every Lima instance asb creates; asb refuses to touch any other instance.
	InstancePrefix = "asb-"
	// DefaultGateway is the address of the host as seen from a Lima VM with the default user-mode network.
	// `asb doctor` verifies that host.lima.internal resolves to it.
	DefaultGateway = "192.168.5.2"
	// PortBase is the first port of the per-VM port ranges. It stays clear of the ports used by the spikes (18853, 18888-18891).
	PortBase   = 19100
	PortsPerVM = 10
	MaxVMs     = 50
)

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

// Ports is the set of host ports one VM uses. All of them listen on the host's loopback address.
type Ports struct {
	Explicit int `json:"explicit"` // explicit HTTP proxy (HTTP_PROXY style clients)
	TLS      int `json:"tls"`      // transparent: TLS, routed by SNI
	HTTP     int `json:"http"`     // transparent: plain HTTP, routed by Host
	DNS      int `json:"dns"`      // transparent: allow-list-only DNS (UDP and TCP)
	Login    int `json:"login"`    // reserved for the login window
}

func PortsFor(slot int) Ports {
	b := PortBase + slot*PortsPerVM
	return Ports{Explicit: b, TLS: b + 1, HTTP: b + 2, DNS: b + 3, Login: b + 4}
}

func (p Ports) All() []int { return []int{p.Explicit, p.TLS, p.HTTP, p.DNS, p.Login} }

type Mount struct {
	Path     string `json:"path"`
	Writable bool   `json:"writable"`
	// At is the path inside the VM when it differs from Path ("" = the same path as on the host).
	At string `json:"at,omitempty"`
}

// MountPoint is where the directory appears inside the VM.
func (m Mount) MountPoint() string {
	if m.At != "" {
		return m.At
	}
	return m.Path
}

// SamePath reports whether the directory has the same path in the VM as on the host, which asb run and asb wt rely on.
func (m Mount) SamePath() bool { return m.MountPoint() == m.Path }

type Forward struct {
	Guest int `json:"guest"`
	Host  int `json:"host"`
}

// HostIP is the host address the forward listens on. macOS lets an unprivileged process bind a port below 1024
// only on the wildcard address (binding 127.0.0.1:443 is refused), so such forwards listen on every interface.
func (f Forward) HostIP() string {
	if f.Host < 1024 {
		return "0.0.0.0"
	}
	return "127.0.0.1"
}

// ExposesLAN reports whether the forward is reachable from other machines on the network.
func (f Forward) ExposesLAN() bool { return f.HostIP() == "0.0.0.0" }

// Spec is the persisted description of one VM (state.json).
type Spec struct {
	Name string `json:"name"`
	// ProjectDir is the host directory whose asb.yaml declares this VM ("" for a VM created with flags). It is never
	// mounted into any VM: the agent must not be able to edit the file that decides what it can reach.
	ProjectDir  string    `json:"project_dir,omitempty"`
	Slot        int       `json:"slot"`
	VMType      string    `json:"vm_type"` // "vz" (default) or "qemu"
	CPUs        int       `json:"cpus"`
	MemoryGiB   int       `json:"memory_gib"`
	DiskGiB     int       `json:"disk_gib"`
	HostGateway string    `json:"host_gateway"`
	Ports       Ports     `json:"ports"`
	Mounts      []Mount   `json:"mounts"`
	Forwards    []Forward `json:"forwards"`
	// Published are the forwards added to a running VM with "asb port publish". They need no VM restart and are
	// re-applied by "asb up". Host ports are always >= 1024 and listen on 127.0.0.1.
	Published []Forward `json:"published,omitempty"`
	Autonomy  string    `json:"autonomy,omitempty"` // default for asb run: ask, edits, allowlist, auto or full
	Upstream  string    `json:"upstream,omitempty"` // proxy the asb proxy uses for this VM: "", "direct" or a proxy URL
	Allow     []string  `json:"allow"`              // extra allow-list entries (host regex, optional ":port,port")
	// Providers are the LLM gateways declared in asb.yaml, by name. DefaultProvider is the one "asb run" uses when no
	// provider is given: SaaS (the vendor, with its OAuth login) or one of Providers.
	// FSCacheTrimSec is the interval of the timer that drops the guest's inode caches (0 = none).
	FSCacheTrimSec  int                 `json:"fs_cache_trim_sec,omitempty"`
	Providers       map[string]Provider `json:"providers,omitempty"`
	ClaudeSettings  map[string]any      `json:"claude_settings,omitempty"` // merged into every Claude settings.json at "asb up"
	DefaultProvider string              `json:"default_provider,omitempty"`
	// Agents records what was installed and logged in. LoginWindow names the agent whose login window is open
	// (the proxy profile is then the permissive login profile); anything non-empty and found later is stale.
	Agents      map[string]AgentState `json:"agents,omitempty"`
	LoginWindow string                `json:"login_window,omitempty"`
	// BootstrapPending is true from the creation of the VM until its first-boot installation (packages, Docker) has
	// been seen to finish. BootstrapOpen records that the hosts of BootstrapAllow are in the proxy profile right now;
	// asb up closes it again whether or not the installation succeeded, and also if asb was killed in between.
	// Packages are the apt packages asb.yaml declares; PackagesDone are those seen installed after the last start.
	Packages         []string  `json:"packages,omitempty"`
	PackagesDone     []string  `json:"packages_done,omitempty"`
	BootstrapPending bool      `json:"bootstrap_pending,omitempty"`
	BootstrapOpen    bool      `json:"bootstrap_open,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

// SaaS names the vendor's own service, the provider that needs no declaration (OAuth login, see asb login).
const SaaS = "saas"

// DefaultProviderPaths are the only paths a gateway's injection rule lets through unless asb.yaml says otherwise. A
// gateway's admin API (keys, users, models) is not among them: the key the proxy injects must not be usable there.
var DefaultProviderPaths = []string{"/v1/messages", "/v1/messages/count_tokens"}

// Provider is an LLM gateway (LiteLLM, for example) that an agent session may use instead of the vendor's SaaS. The
// VM holds a dummy key for it; the proxy swaps in the real one from KeyFile, which stays on the host.
type Provider struct {
	BaseURL string            `json:"base_url"`        // http://HOST, what the agent's ANTHROPIC_BASE_URL is set to
	Host    string            `json:"host"`            // the host part of BaseURL, lower case
	KeyFile string            `json:"key_file"`        // absolute path on the host
	Proxy   string            `json:"proxy,omitempty"` // upstream proxy for this host only ("" = the VM's upstream)
	Paths   []string          `json:"paths"`           // paths the injection rule lets through
	Env     map[string]string `json:"env,omitempty"`   // more variables for sessions on this provider (not secrets: the VM sees them)
}

// AgentState is what asb knows about one agent in a VM.
type AgentState struct {
	Version   string `json:"version"`
	Installed bool   `json:"installed"`
	LoggedIn  bool   `json:"logged_in"`
}

func (s Spec) Instance() string { return InstancePrefix + s.Name }

// EffectiveVMType is vz unless qemu was requested (older macOS, or Intel Macs where vz is unavailable).
func (s Spec) EffectiveVMType() string {
	if s.VMType == "qemu" {
		return "qemu"
	}
	return "vz"
}

// MountType is the file sharing mechanism that fits the VM type.
func (s Spec) MountType() string {
	if s.EffectiveVMType() == "qemu" {
		return "reverse-sshfs"
	}
	return "virtiofs"
}

func ValidateName(n string) error {
	if !nameRE.MatchString(n) {
		return fmt.Errorf("invalid VM name %q: use lowercase letters, digits and '-', starting with a letter (max 31 characters)", n)
	}
	return nil
}

// within reports whether child is parent itself or lies below it.
func within(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// CheckMount rejects mounts that would expose asb's own state (CA key, real credentials), the whole host, or the
// project directory of any VM (its asb.yaml). protect lists project directories that are not recorded yet.
func CheckMount(path string, protect ...string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("mount path must be absolute: %s", path)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("mount path: %w", err)
	}
	if st, err := os.Stat(real); err != nil || !st.IsDir() {
		return "", fmt.Errorf("mount path is not a directory: %s", path)
	}
	if real == "/" {
		return "", fmt.Errorf("refusing to mount /")
	}
	root := home.Root()
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	if rel, err := filepath.Rel(real, root); err == nil && !strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("refusing to mount %s: it contains asb's state directory (%s), which holds the CA key and credentials", path, root)
	}
	dirs := append([]string{}, protect...)
	if all, err := List(); err == nil {
		for _, o := range all {
			if o.ProjectDir != "" {
				dirs = append(dirs, o.ProjectDir)
			}
		}
	}
	for _, d := range dirs {
		if r, err := filepath.EvalSymlinks(d); err == nil {
			d = r
		}
		if within(real, d) {
			return "", fmt.Errorf("refusing to mount %s: it contains the project directory %s, whose asb.yaml decides what the VM may reach", path, d)
		}
	}
	if h, err := os.UserHomeDir(); err == nil {
		if hr, err := filepath.EvalSymlinks(h); err == nil && hr == real {
			return "", fmt.Errorf("refusing to mount the whole home directory; mount the project directory instead")
		}
	}
	return real, nil
}

func (s Spec) Validate() error {
	if err := ValidateName(s.Name); err != nil {
		return err
	}
	if s.VMType != "" && s.VMType != "vz" && s.VMType != "qemu" {
		return fmt.Errorf("vm type must be vz or qemu, got %q", s.VMType)
	}
	if s.CPUs < 1 || s.MemoryGiB < 1 || s.DiskGiB < 5 {
		return fmt.Errorf("resources too small (cpus>=1, memory>=1GiB, disk>=5GiB)")
	}
	if s.Slot < 0 || s.Slot >= MaxVMs {
		return fmt.Errorf("slot out of range: %d", s.Slot)
	}
	if net.ParseIP(s.HostGateway) == nil {
		return fmt.Errorf("invalid host gateway %q", s.HostGateway)
	}
	for _, f := range s.Forwards {
		if f.Guest < 1 || f.Guest > 65535 || f.Host < 1 || f.Host > 65535 {
			return fmt.Errorf("forward %d:%d: ports must be between 1 and 65535", f.Guest, f.Host)
		}
	}
	return nil
}

// AllocateSlot returns the lowest slot that no existing VM uses and whose ports are free on the host.
func AllocateSlot(used map[int]bool) (int, error) {
	for slot := 0; slot < MaxVMs; slot++ {
		if used[slot] {
			continue
		}
		free := true
		for _, p := range PortsFor(slot).All() {
			if !portFree(p) {
				free = false
				break
			}
		}
		if free {
			return slot, nil
		}
	}
	return 0, fmt.Errorf("no free port range left (%d VMs max)", MaxVMs)
}

func portFree(p int) bool {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
	if err != nil {
		return false
	}
	l.Close()
	u, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
	if err != nil {
		return false
	}
	u.Close()
	return true
}

func render(name string, data any) (string, error) {
	t, err := template.New(name).Funcs(template.FuncMap{"indent": indent}).ParseFS(tplFS, "templates/"+name)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := t.ExecuteTemplate(&b, name, data); err != nil {
		return "", err
	}
	return b.String(), nil
}

func indent(n int, s string) string {
	pad := strings.Repeat(" ", n)
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = pad + l
		}
	}
	return strings.Join(lines, "\n")
}

func asset(name string) (string, error) {
	b, err := tplFS.ReadFile("templates/" + name)
	return string(b), err
}

// LimaYAML renders the complete Lima definition of the VM.
func (s Spec) LimaYAML() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	egress, err := render("egress.sh.tmpl", s)
	if err != nil {
		return nil, err
	}
	lockdown, err := render("lockdown.sh.tmpl", struct{ EgressScript string }{strings.TrimRight(egress, "\n")})
	if err != nil {
		return nil, err
	}
	bootstrap, err := asset("bootstrap.sh")
	if err != nil {
		return nil, err
	}
	apply, err := asset("apply.sh")
	if err != nil {
		return nil, err
	}
	userdocker, err := asset("userdocker.sh")
	if err != nil {
		return nil, err
	}
	fscache, err := s.FSCacheScript()
	if err != nil {
		return nil, err
	}
	packages, err := s.PackagesScript()
	if err != nil {
		return nil, err
	}
	out, err := render("lima.yaml.tmpl", struct {
		Spec
		Lockdown, Bootstrap, Apply, UserDocker, FSCache, PackagesScript string
		VMTypeName, MountTypeName                                       string
	}{s, lockdown, bootstrap, apply, userdocker, fscache, packages, s.EffectiveVMType(), s.MountType()})
	return []byte(out), err
}

// FSCacheProvisionIndex is the position of the cache-trim script among the provision entries of the Lima definition.
// It is the last one, so an instance created before it existed gets it by setting that index (see LimaEditArgs).
const FSCacheProvisionIndex = 5

// PackagesProvisionIndex is the position of the apt packages script, after the cache-trim one. An instance created
// before it existed gets it by setting that index (see LimaEditArgs).
const PackagesProvisionIndex = 6

// PackageNameRE is what an apt package name may look like. The names go into a shell script, so nothing else passes.
var PackageNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)

// PackagesScript renders the provision script that installs the declared apt packages that are missing.
func (s Spec) PackagesScript() (string, error) {
	for _, p := range s.Packages {
		if !PackageNameRE.MatchString(p) {
			return "", fmt.Errorf("package %q is not an apt package name", p)
		}
	}
	out, err := render("packages.sh.tmpl", struct{ Packages string }{strings.Join(s.Packages, " ")})
	return strings.TrimRight(out, "\n"), err
}

// PackagesMissing lists the declared packages not seen installed.
func (s Spec) PackagesMissing() []string {
	var out []string
	for _, p := range s.Packages {
		if !slices.Contains(s.PackagesDone, p) {
			out = append(out, p)
		}
	}
	return out
}

// PackagesPending reports whether a declared package has not been seen installed, so that the next start needs the
// Ubuntu archives in the proxy profile.
func (s Spec) PackagesPending() bool {
	return len(s.PackagesMissing()) > 0
}

// FSCacheScript renders the provision script that installs (or, with no interval, removes) the cache-trim timer.
func (s Spec) FSCacheScript() (string, error) {
	out, err := render("fscache.sh.tmpl", struct{ Seconds int }{s.FSCacheTrimSec})
	return strings.TrimRight(out, "\n"), err
}

// DoctorScript renders the in-VM checks.
func (s Spec) DoctorScript() (string, error) { return render("doctor.sh.tmpl", s) }

// ProbeScript returns the boot-window probe.
func ProbeScript() (string, error) { return asset("probe.sh") }

// BaseAllow is the allow list every VM starts with (Docker Hub, needed for pulls).
var BaseAllow = []proxy.AllowConfig{
	{Host: `^registry-1\.docker\.io$`, Ports: []int{443}},
	{Host: `^auth\.docker\.io$`, Ports: []int{443}},
	{Host: `^production\.cloudflare\.docker\.com$`, Ports: []int{443}},
	{Host: `^production\.cloudfront\.docker\.com$`, Ports: []int{443}},
}

// BootstrapAllow is what the first-boot installation needs, and only while BootstrapOpen is set: the Ubuntu archives
// (plain HTTP; ports.ubuntu.com serves arm64) and the Docker installation script and repository.
var BootstrapAllow = []proxy.AllowConfig{
	{Host: `^archive\.ubuntu\.com$`, Ports: []int{80}},
	{Host: `^security\.ubuntu\.com$`, Ports: []int{80}},
	{Host: `^ports\.ubuntu\.com$`, Ports: []int{80}},
	{Host: `^get\.docker\.com$`, Ports: []int{443}},
	{Host: `^download\.docker\.com$`, Ports: []int{443}},
}

// AllowPresets are named groups of allow-list entries for common toolchains. They are expanded into the VM's own
// allow list when it is created. SNI-only filtering cannot tell a harmless download from a request that carries data,
// so a preset widens what a compromised agent could reach: pick only what the project needs.
var AllowPresets = map[string][]string{
	// mise: its own hosts plus the download sites of the major tools it installs (aqua registry and GitHub releases,
	// Node, Go, Java vendors, Maven/Gradle, Ruby, Rust, Deno, Terraform). Python and Bun come from GitHub releases.
	"mise": {
		`^(api\.)?github\.com$`, `^(objects|release-assets|github-releases|raw)\.githubusercontent\.com$`,
		`^mise(-versions|-java)?\.jdx\.dev$`,
		`^nodejs\.org$`, `^go\.dev$`, `^dl\.google\.com$`,
		`^api\.adoptium\.net$`, `^download\.java\.net$`, `^download\.oracle\.com$`, `^corretto\.aws$`, `^cdn\.azul\.com$`,
		`^(archive|dlcdn|downloads)\.apache\.org$`, `^downloads\.gradle\.org$`, `^services\.gradle\.org$`,
		`^cache\.ruby-lang\.org$`, `^static\.rust-lang\.org$`, `^dl\.deno\.land$`, `^releases\.hashicorp\.com$`,
	},
	"npm":   {`^registry\.npmjs\.org$`},
	"maven": {`^repo1?\.maven\.org$`, `^repo\.maven\.apache\.org$`, `^plugins\.gradle\.org$`, `^services\.gradle\.org$`},
	"pypi":  {`^pypi\.org$`, `^files\.pythonhosted\.org$`},
	"go":    {`^proxy\.golang\.org$`, `^sum\.golang\.org$`},
}

// ParseAllow parses "host-regex" or "host-regex:443,80" into an allow entry.
func ParseAllow(s string) (proxy.AllowConfig, error) {
	host, ports := s, ""
	if i := strings.LastIndex(s, ":"); i > 0 && regexp.MustCompile(`^[0-9,]+$`).MatchString(s[i+1:]) {
		host, ports = s[:i], s[i+1:]
	}
	if _, err := regexp.Compile(host); err != nil {
		return proxy.AllowConfig{}, fmt.Errorf("allow %q: %w", s, err)
	}
	a := proxy.AllowConfig{Host: host}
	for _, p := range strings.Split(ports, ",") {
		if p == "" {
			continue
		}
		var n int
		if _, err := fmt.Sscanf(p, "%d", &n); err != nil || n < 1 || n > 65535 {
			return proxy.AllowConfig{}, fmt.Errorf("allow %q: bad port %q", s, p)
		}
		a.Ports = append(a.Ports, n)
	}
	return a, nil
}

// Paths the agents use on their API hosts (observed with the real clients; everything else is refused by the proxy).
var (
	claudePaths = []string{"/v1/messages", "/v1/mcp_servers", "/api/eval/*", "/api/oauth/organizations/*", "/api/organizations/*",
		"/api/claude_code_penguin_mode", "/api/claude_cli/bootstrap", "/api/directory/server-urls", "/api/event_logging/*",
		// /remote-control: the session registers an environment and then receives its work through these.
		"/v1/environment_providers", "/v1/code/*"}
	// claudeOwnAuthPaths: the worker of /remote-control authenticates with a per-session token that Anthropic issues
	// to it, not with the login token, so the dummy check cannot apply there. This lets any client send any
	// credential to these paths, which is the price of /remote-control (the agent could address another session).
	claudeOwnAuthPaths = []string{"/v1/code/sessions/*"}
	codexPaths         = []string{"/backend-api/wham/*", "/backend-api/codex/*", "/backend-api/ps/*"}
)

// loginHosts are the hosts an agent needs while its login window is open.
var loginHosts = map[string][]string{
	"claude": {`^claude\.ai$`, `^platform\.claude\.com$`, `^api\.anthropic\.com$`},
	"codex":  {`^auth\.openai\.com$`, `^chatgpt\.com$`, `^api\.openai\.com$`},
}

func (s Spec) agent(name string) AgentState { return s.Agents[name] }

// Profile returns the proxy profile of the VM: its listeners, its allow list and, for every agent that is logged
// in, the rule that swaps the dummy token for the real one. While a login window is open it is the login profile.
func (s Spec) Profile() (proxy.ProfileConfig, error) {
	if s.LoginWindow != "" {
		return s.loginProfile(s.LoginWindow)
	}
	pc, err := s.baseProfile()
	if err != nil {
		return pc, err
	}
	if s.agent("claude").LoggedIn {
		pc.Allow = append(pc.Allow, proxy.AllowConfig{Host: `^claude\.ai$`, Ports: []int{443}}, proxy.AllowConfig{Host: `^downloads\.claude\.ai$`, Ports: []int{443}})
		pc.Inject = append(pc.Inject, proxy.InjectConfig{Host: "api.anthropic.com", Scheme: "https",
			DummyFile: keeper.DummyClaude(s.Name), Token: proxy.TokenConfig{Kind: "claude-oauth", Path: keeper.ClaudeCreds(s.Name)}, Paths: claudePaths, OwnAuthPaths: claudeOwnAuthPaths})
	}
	if s.agent("codex").LoggedIn {
		pc.Inject = append(pc.Inject, proxy.InjectConfig{Host: "chatgpt.com", Scheme: "https",
			DummyFile: keeper.DummyCodex(s.Name), Token: proxy.TokenConfig{Kind: "bearer-file", Path: keeper.CodexAccess(s.Name)}, Paths: codexPaths})
	}
	return pc, nil
}

// loginProfile opens only what the login of one agent needs and injects nothing, so that the real login traffic passes untouched.
func (s Spec) loginProfile(agent string) (proxy.ProfileConfig, error) {
	hosts, ok := loginHosts[agent]
	if !ok {
		return proxy.ProfileConfig{}, fmt.Errorf("unknown agent %q", agent)
	}
	pc, err := s.baseProfile()
	if err != nil {
		return pc, err
	}
	for _, h := range hosts {
		pc.Allow = append(pc.Allow, proxy.AllowConfig{Host: h, Ports: []int{443}})
	}
	return pc, nil
}

// LoginProfile is the profile used while the login window of an agent is open.
func (s Spec) LoginProfile(agent string) (proxy.ProfileConfig, error) { return s.loginProfile(agent) }

func (s Spec) baseProfile() (proxy.ProfileConfig, error) {
	allow := append([]proxy.AllowConfig(nil), BaseAllow...)
	for _, a := range s.Allow {
		pa, err := ParseAllow(a)
		if err != nil {
			return proxy.ProfileConfig{}, err
		}
		allow = append(allow, pa)
	}
	if s.BootstrapOpen {
		allow = append(allow, BootstrapAllow...)
	}
	addr := func(p int) string { return fmt.Sprintf("127.0.0.1:%d", p) }
	var up *proxy.UpstreamConfig
	if s.Upstream != "" {
		up = &proxy.UpstreamConfig{Proxy: s.Upstream}
	}
	pc := proxy.ProfileConfig{
		Name:     s.Name,
		Upstream: up,
		Listen:   addr(s.Ports.Explicit),
		Transparent: &proxy.TransparentConfig{
			TLSListen: addr(s.Ports.TLS), HTTPListen: addr(s.Ports.HTTP), DNSListen: addr(s.Ports.DNS),
		},
		Allow: allow,
	}
	s.addProviders(&pc)
	return pc, nil
}

// addProviders gives every gateway provider its injection rule, and its own upstream proxy when it names one. The
// gateway is plain http, so the proxy swaps the key in the forwarded request and decrypts nothing: no CA is involved.
// The rules stay in the login profile too: they touch a host no login needs, so they cannot disturb a login.
func (s Spec) addProviders(pc *proxy.ProfileConfig) {
	names := make([]string, 0, len(s.Providers))
	for n := range s.Providers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		pv := s.Providers[n]
		pc.Inject = append(pc.Inject, proxy.InjectConfig{Host: pv.Host, Port: 80, Scheme: "http",
			DummyFile: keeper.ProviderDummy(s.Name, n), Token: proxy.TokenConfig{Kind: "bearer-file", Path: pv.KeyFile}, Paths: pv.Paths})
		if pv.Proxy != "" {
			pc.Chain = append(pc.Chain, proxy.ChainConfig{Host: "^" + regexp.QuoteMeta(pv.Host) + "$", Proxy: pv.Proxy})
		}
	}
}

// ---- persistence ----

func (s Spec) Save() error {
	if err := os.MkdirAll(home.VMDir(s.Name), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(home.StateFile(s.Name), b, 0o600)
}

// Load reads the state of a VM that asb created. A name without a state file is not an asb VM.
func Load(name string) (Spec, error) {
	if err := ValidateName(name); err != nil {
		return Spec{}, err
	}
	b, err := os.ReadFile(home.StateFile(name))
	if err != nil {
		if os.IsNotExist(err) {
			return Spec{}, fmt.Errorf("no asb VM named %q (asb only manages the VMs it created)", name)
		}
		return Spec{}, err
	}
	var s Spec
	if err := json.Unmarshal(b, &s); err != nil {
		return Spec{}, err
	}
	return s, nil
}

// List returns every VM asb created, sorted by name.
func List() ([]Spec, error) {
	entries, err := os.ReadDir(home.VMsDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Spec
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if s, err := Load(e.Name()); err == nil {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func UsedSlots() (map[int]bool, error) {
	l, err := List()
	if err != nil {
		return nil, err
	}
	m := map[int]bool{}
	for _, s := range l {
		m[s.Slot] = true
	}
	return m, nil
}

// Remove deletes the persisted state of a VM.
func Remove(name string) error { return os.RemoveAll(home.VMDir(name)) }

// CheckForwardsFree refuses forwards whose host port is already forwarded by another asb VM or is in use on the host.
func CheckForwardsFree(s Spec) error {
	others, err := List()
	if err != nil {
		return err
	}
	for _, f := range s.Forwards {
		for _, o := range others {
			if o.Name == s.Name {
				continue
			}
			for _, of := range append(append([]Forward{}, o.Forwards...), o.Published...) {
				if of.Host == f.Host {
					return fmt.Errorf("host port %d is already forwarded by the VM %q; only one VM can own a host port", f.Host, o.Name)
				}
			}
		}
		if !hostPortFree(f.Host) {
			return fmt.Errorf("host port %d is already in use by another process", f.Host)
		}
	}
	return nil
}

// HostPortFree reports whether nothing on the host listens on the port.
func HostPortFree(port int) bool { return hostPortFree(port) }

// HostPortOwner returns the asb VM (other than self) that forwards the host port, or "".
func HostPortOwner(self string, port int) string {
	others, _ := List()
	for _, o := range others {
		if o.Name == self {
			continue
		}
		for _, f := range append(append([]Forward{}, o.Forwards...), o.Published...) {
			if f.Host == port {
				return o.Name
			}
		}
	}
	return ""
}

// hostPortFree reports whether nothing listens on the port. On macOS a wildcard bind succeeds even when another
// process listens on 127.0.0.1 only (Go sets SO_REUSEADDR), so a bind check alone is not enough: also try to connect.
func hostPortFree(port int) bool {
	if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond); err == nil {
		c.Close()
		return false
	}
	l, err := net.Listen("tcp", fmt.Sprintf(":%d", port)) // the wildcard bind is what Lima does for ports below 1024
	if err != nil {
		return false
	}
	l.Close()
	return true
}

// AutonomyLevels are the values of Spec.Autonomy and of "asb run -autonomy".
var AutonomyLevels = []string{"ask", "edits", "allowlist", "auto", "full"}

// ValidAutonomy reports whether level is one of AutonomyLevels ("" counts as unset and is valid).
func ValidAutonomy(level string) bool {
	if level == "" {
		return true
	}
	for _, l := range AutonomyLevels {
		if l == level {
			return true
		}
	}
	return false
}

package vm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ProjectFile is the name of the file that declares a VM. It lives in a project directory that is never mounted.
const ProjectFile = "asb.yaml"

// MiseToolRE is what a mise tool spec may look like. The specs go into a shell command, so nothing else passes.
var MiseToolRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:@._/+-]*$`)

// ProjectConfig is asb.yaml as written. Memory and disk are in GiB; paths may start with ~ or be relative to the
// project directory; forwards are "guest:host".
type ProjectConfig struct {
	Name     string   `yaml:"name"`
	VMType   string   `yaml:"vm_type"`
	CPUs     int      `yaml:"cpus"`
	Memory   int      `yaml:"memory"`
	Disk     int      `yaml:"disk"`
	Mounts   []string `yaml:"mounts"`
	MountsRO []string `yaml:"mounts_ro"`
	Upstream string   `yaml:"upstream"`
	Tools    []string `yaml:"tools"`
	// MiseTools are mise tool specs (yq, node@22, aqua:mikefarah/yq) that asb up installs with "mise use -g" when the
	// VM does not have them, so that a new VM gets them too. They download through the proxy: allow_presets: [mise].
	MiseTools []string `yaml:"mise_tools"`
	// Packages are apt packages (xmllint is in libxml2-utils) installed as root at the start that follows the edit.
	Packages     []string `yaml:"packages"`
	Allow        []string `yaml:"allow"`
	AllowPresets []string `yaml:"allow_presets"`
	Forwards     []string `yaml:"forwards"`
	Autonomy     string   `yaml:"autonomy"`
	// ClaudeSettings is merged into the settings.json of every Claude Code configuration in the VM at each "asb up",
	// so that it survives a new VM: maps are merged, lists are unioned, anything else is replaced.
	ClaudeSettings map[string]any `yaml:"claude_settings"`
	// FSCacheTrim is a duration such as 10m: how often the VM drops its cached directory entries and inodes, so that the
	// host's table of file descriptors and vnodes does not stay full of what a build read once. Default: never.
	FSCacheTrim string `yaml:"fs_cache_trim"`
	// DefaultProvider is "saas" (the default) or the name of one of Providers.
	DefaultProvider string                    `yaml:"default_provider"`
	Providers       map[string]ProviderConfig `yaml:"providers"`
}

// ProviderConfig is one entry of providers: in asb.yaml.
type ProviderConfig struct {
	BaseURL string            `yaml:"base_url"`
	KeyFile string            `yaml:"key_file"`
	Proxy   string            `yaml:"proxy"`
	Paths   []string          `yaml:"paths"`
	Env     map[string]string `yaml:"env"`
}

// Declared is what asb.yaml asks for, resolved and validated. Runtime state (slot, ports, agents) is not part of it.
type Declared struct {
	Name      string
	VMType    string
	CPUs      int
	MemoryGiB int
	DiskGiB   int
	Mounts    []Mount
	Forwards  []Forward
	Allow     []string
	Upstream  string
	Tools     []string // helper programs asb up installs into the VM when they are missing
	Packages  []string // apt packages installed by a root provision script at start
	MiseTools []string // installed by asb up through mise, as the VM user; not part of the stored VM
	Autonomy  string
	// ClaudeSettings is the claude_settings: map of asb.yaml, as parsed.
	ClaudeSettings map[string]any
	Providers      map[string]Provider
	// FSCacheTrimSec is 0 or at least MinFSCacheTrimSec.
	FSCacheTrimSec int
	// DefaultProvider is always set: SaaS or a key of Providers.
	DefaultProvider string
}

// KnownTools are the helper programs that asb.yaml may list under tools. They are fetched and verified on the host and
// copied into the VM (asb install), because the bootstrap's package installation does not carry them.
var KnownTools = []string{"ast-grep", "mise"}

// Project is a loaded project directory.
type Project struct {
	Dir string
	Declared
}

// LoadProject reads dir/asb.yaml. Unknown keys are errors, so that a misspelt "mounts_ro" cannot silently widen or
// narrow what the VM gets.
func LoadProject(dir string) (Project, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return Project{}, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return Project{}, fmt.Errorf("project directory: %w", err)
	}
	b, err := os.ReadFile(filepath.Join(real, ProjectFile))
	if err != nil {
		if os.IsNotExist(err) {
			return Project{}, fmt.Errorf("no %s in %s (give a VM name for the flag mode: asb up NAME ...)", ProjectFile, real)
		}
		return Project{}, err
	}
	var c ProjectConfig
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return Project{}, fmt.Errorf("%s: %w", filepath.Join(real, ProjectFile), err)
	}
	d, err := c.resolve(real)
	if err != nil {
		return Project{}, fmt.Errorf("%s: %w", filepath.Join(real, ProjectFile), err)
	}
	return Project{Dir: real, Declared: d}, nil
}

func (c ProjectConfig) resolve(dir string) (Declared, error) {
	d := Declared{Name: c.Name, VMType: c.VMType, CPUs: c.CPUs, MemoryGiB: c.Memory, DiskGiB: c.Disk, Autonomy: c.Autonomy, ClaudeSettings: c.ClaudeSettings}
	if d.Name == "" {
		d.Name = strings.ToLower(filepath.Base(dir))
	}
	if err := ValidateName(d.Name); err != nil {
		return d, fmt.Errorf("%w (set name: in %s)", err, ProjectFile)
	}
	if d.VMType == "" {
		d.VMType = "vz"
	}
	if d.CPUs == 0 {
		d.CPUs = 2
	}
	if d.MemoryGiB == 0 {
		d.MemoryGiB = 4
	}
	if d.DiskGiB == 0 {
		d.DiskGiB = 40
	}
	if err := ValidateUpstream(c.Upstream); err != nil {
		return d, err
	}
	d.Upstream = c.Upstream
	for _, p := range c.Packages {
		if !PackageNameRE.MatchString(p) {
			return d, fmt.Errorf("packages: %q is not an apt package name", p)
		}
	}
	d.Packages = c.Packages
	for _, m := range c.MiseTools {
		if !MiseToolRE.MatchString(m) {
			return d, fmt.Errorf("mise_tools: %q is not a mise tool spec (for example yq or node@22)", m)
		}
	}
	d.MiseTools = c.MiseTools
	d.Tools = c.Tools
	if c.Tools == nil { // not written at all: the default; "tools: []" asks for none
		d.Tools = append([]string{}, KnownTools...)
	}
	for _, tl := range d.Tools {
		if !slices.Contains(KnownTools, tl) {
			return d, fmt.Errorf("unknown tool %q (known: %s; claude and codex are installed with asb install and asb login)", tl, strings.Join(KnownTools, ", "))
		}
	}
	if c.FSCacheTrim != "" {
		iv, err := time.ParseDuration(c.FSCacheTrim)
		if err != nil || iv < MinFSCacheTrim {
			return d, fmt.Errorf("fs_cache_trim %q must be a duration of at least %s, for example 10m", c.FSCacheTrim, MinFSCacheTrim)
		}
		d.FSCacheTrimSec = int(iv / time.Second)
	}
	if !ValidAutonomy(d.Autonomy) {
		return d, fmt.Errorf("unknown autonomy %q (known: %s)", d.Autonomy, strings.Join(AutonomyLevels, ", "))
	}
	seen := map[string]bool{}
	for _, group := range []struct {
		paths    []string
		writable bool
	}{{c.Mounts, true}, {c.MountsRO, false}} {
		for _, p := range group.paths {
			host, at, err := splitMount(p)
			if err != nil {
				return d, err
			}
			real, err := CheckMount(expandPath(dir, host), dir)
			if err != nil {
				return d, err
			}
			m := Mount{Path: real, Writable: group.writable, At: at}
			if seen[m.MountPoint()] {
				return d, fmt.Errorf("two mounts appear at %s in the VM", m.MountPoint())
			}
			seen[m.MountPoint()] = true
			d.Mounts = append(d.Mounts, m)
		}
	}
	if err := checkProjectDirNotMounted(d.Name, dir, d.Mounts); err != nil {
		return d, err
	}
	for _, f := range c.Forwards {
		fw, err := ParseForward(f)
		if err != nil {
			return d, err
		}
		d.Forwards = append(d.Forwards, fw)
	}
	d.Allow = append(d.Allow, c.Allow...)
	for _, pr := range c.AllowPresets {
		entries, ok := AllowPresets[pr]
		if !ok {
			return d, fmt.Errorf("unknown allow preset %q", pr)
		}
		d.Allow = append(d.Allow, entries...)
	}
	for _, a := range d.Allow {
		if _, err := ParseAllow(a); err != nil {
			return d, err
		}
	}
	if err := d.resolveProviders(c, dir); err != nil {
		return d, err
	}
	return d, nil
}

var providerNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,19}$`)

func (d *Declared) resolveProviders(c ProjectConfig, dir string) error {
	d.DefaultProvider = c.DefaultProvider
	if d.DefaultProvider == "" {
		d.DefaultProvider = SaaS
	}
	hosts := map[string]string{}
	for _, name := range sortedKeys(c.Providers) {
		pc := c.Providers[name]
		if !providerNameRe.MatchString(name) || name == SaaS {
			return fmt.Errorf("provider name %q: use lower-case letters, digits and '-' (at most 20), and not %q", name, SaaS)
		}
		pv, err := pc.resolve(name, dir, d.Mounts)
		if err != nil {
			return err
		}
		if other, dup := hosts[pv.Host]; dup {
			return fmt.Errorf("providers %s and %s use the same host %s", other, name, pv.Host)
		}
		hosts[pv.Host] = name
		if d.Providers == nil {
			d.Providers = map[string]Provider{}
		}
		d.Providers[name] = pv
	}
	if d.DefaultProvider != SaaS {
		if _, ok := d.Providers[d.DefaultProvider]; !ok {
			return fmt.Errorf("default_provider %q is not declared under providers (use %s or one of: %s)", d.DefaultProvider, SaaS, strings.Join(sortedKeys(c.Providers), ", "))
		}
	}
	return nil
}

func (pc ProviderConfig) resolve(name, dir string, mounts []Mount) (Provider, error) {
	var pv Provider
	u, err := url.Parse(pc.BaseURL)
	if err != nil || pc.BaseURL == "" {
		return pv, fmt.Errorf("provider %s: base_url must be a URL like http://gateway.example.com", name)
	}
	if u.Scheme == "https" {
		return pv, fmt.Errorf("provider %s: https gateways are not supported yet (the proxy would have to decrypt them, which needs a new CA); use the gateway's http address", name)
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case u.Scheme != "http" || host == "":
		return pv, fmt.Errorf("provider %s: base_url must start with http://", name)
	case u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/"):
		return pv, fmt.Errorf("provider %s: base_url must be only http://HOST (no user, path or query), got %q", name, pc.BaseURL)
	case u.Port() != "" && u.Port() != "80":
		return pv, fmt.Errorf("provider %s: only port 80 is reachable from the VM, got %q", name, u.Port())
	case net.ParseIP(host) != nil:
		return pv, fmt.Errorf("provider %s: use the gateway's name, not an IP address (the proxy routes plain HTTP by Host)", name)
	}
	pv.BaseURL, pv.Host = "http://"+host, host
	if pc.KeyFile == "" {
		return pv, fmt.Errorf("provider %s: key_file is required (a file on this Mac that holds the gateway's key)", name)
	}
	pv.KeyFile = expandPath(dir, pc.KeyFile)
	if real, err := filepath.EvalSymlinks(pv.KeyFile); err == nil {
		pv.KeyFile = real
	}
	for _, m := range mounts {
		if pv.KeyFile == m.Path || strings.HasPrefix(pv.KeyFile, m.Path+string(filepath.Separator)) {
			return pv, fmt.Errorf("provider %s: key_file %s is inside the mount %s, so the VM could read it", name, pv.KeyFile, m.Path)
		}
	}
	if pc.Proxy == "direct" {
		return pv, fmt.Errorf("provider %s: proxy must be a proxy URL; leave it out to use the VM's upstream", name)
	}
	if err := ValidateUpstream(pc.Proxy); err != nil {
		return pv, fmt.Errorf("provider %s: %w", name, err)
	}
	pv.Proxy = pc.Proxy
	pv.Paths = pc.Paths
	if len(pv.Paths) == 0 {
		pv.Paths = append([]string{}, DefaultProviderPaths...)
	}
	for _, p := range pv.Paths {
		if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.ContainsAny(p, " \t?#") {
			return pv, fmt.Errorf("provider %s: paths must be absolute without '..', got %q", name, p)
		}
	}
	for _, k := range sortedKeys(pc.Env) {
		if err := checkProviderEnv(k, pc.Env[k]); err != nil {
			return pv, fmt.Errorf("provider %s: env: %w", name, err)
		}
		if pv.Env == nil {
			pv.Env = map[string]string{}
		}
		pv.Env[k] = pc.Env[k]
	}
	return pv, nil
}

var envNameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// reservedEnv are the variables asb sets itself (the gateway's address, the dummy key, the config directory, the
// CA) or that decide how a program is loaded or which proxy it uses. Letting asb.yaml set them would let one line
// undo what keeps the real key and the proxy in place.
var reservedEnv = map[string]string{
	"ANTHROPIC_BASE_URL": "base_url", "ANTHROPIC_AUTH_TOKEN": "", "ANTHROPIC_API_KEY": "",
	"CLAUDE_CONFIG_DIR": "", "NODE_EXTRA_CA_CERTS": "", "DISABLE_AUTOUPDATER": "", "ASB_PROJECT": "",
	"PATH": "", "HOME": "", "SHELL": "", "BASH_ENV": "", "ENV": "", "IFS": "", "PS4": "", "PROMPT_COMMAND": "",
	"HTTP_PROXY": "", "HTTPS_PROXY": "", "ALL_PROXY": "", "NO_PROXY": "", "SSL_CERT_FILE": "", "SSL_CERT_DIR": "",
}

func checkProviderEnv(k, v string) error {
	if !envNameRe.MatchString(k) {
		return fmt.Errorf("%q is not a variable name (upper case letters, digits and _)", k)
	}
	if use, bad := reservedEnv[k]; bad {
		if use != "" {
			return fmt.Errorf("%s is set from %s; do not list it here", k, use)
		}
		return fmt.Errorf("%s is managed by asb and cannot be set here", k)
	}
	for _, pre := range []string{"LD_", "DYLD_", "NODE_", "BASH_FUNC_"} {
		if strings.HasPrefix(k, pre) {
			return fmt.Errorf("%s changes how programs are loaded and cannot be set here", k)
		}
	}
	if strings.ContainsAny(v, "\x00\n\r") {
		return fmt.Errorf("the value of %s must be one line", k)
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// splitMount splits "host" or "host:guest" and checks the guest path.
func splitMount(s string) (host, at string, err error) {
	host, at, has := strings.Cut(s, ":")
	if !has {
		return host, "", nil
	}
	if err := CheckGuestPath(at); err != nil {
		return "", "", fmt.Errorf("mount %q: %w", s, err)
	}
	return host, filepath.Clean(at), nil
}

// guestMountRoots are the places a directory may be mounted at inside the VM. Anything else (/etc, /usr, /var, ...)
// could hide files the lockdown relies on, such as the sudoers rule or the egress unit.
var guestMountRoots = []string{"/home/", "/mnt/", "/opt/", "/srv/", "/Users/", "/Volumes/"}

// CheckGuestPath validates the VM side of "host:guest".
func CheckGuestPath(p string) error {
	c := filepath.Clean(p)
	if !filepath.IsAbs(p) || c != strings.TrimSuffix(p, "/") {
		return fmt.Errorf("the path in the VM must be absolute and without . or .. (got %q)", p)
	}
	ok := false
	for _, root := range guestMountRoots {
		if strings.HasPrefix(c, root) {
			ok = true
		}
	}
	if !ok {
		return fmt.Errorf("the path in the VM must be under %s (got %q)", strings.Join(guestMountRoots, " "), p)
	}
	// /home/USER itself is the VM user's home: mounting there would hide the tools and settings asb puts in it.
	if strings.HasPrefix(c, "/home/") && strings.Count(c, "/") < 3 {
		return fmt.Errorf("refusing to mount over a home directory (got %q)", p)
	}
	return nil
}

// expandPath resolves ~ and paths relative to the project directory, which CheckMount requires to be absolute.
func expandPath(dir, p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(h, strings.TrimPrefix(p, "~"))
		}
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	return filepath.Clean(p)
}

// ValidateUpstream accepts "" (the proxy's global setting), "direct" (no upstream proxy for this VM) or the URL of an
// http, https, socks5 or socks5h proxy. The proxy resolves "localhost" on the host, not in the VM.
func ValidateUpstream(s string) error {
	if s == "" || s == "direct" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("upstream %q: use a URL such as http://localhost:3128, or direct", redactURL(s))
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
		return nil
	}
	return fmt.Errorf("upstream %q: scheme must be http, https, socks5 or socks5h", redactURL(s))
}

// redactURL hides a password in a proxy URL before it is shown in an error.
func redactURL(s string) string {
	if u, err := url.Parse(s); err == nil && u.User != nil {
		return u.Redacted()
	}
	return s
}

// ParseForward parses "guest:host".
func ParseForward(s string) (Forward, error) {
	g, h, ok := strings.Cut(s, ":")
	gn, gerr := strconv.Atoi(g)
	hn, herr := strconv.Atoi(h)
	if !ok || gerr != nil || herr != nil {
		return Forward{}, fmt.Errorf("forward %q: use guest:host", s)
	}
	return Forward{Guest: gn, Host: hn}, nil
}

// checkProjectDirNotMounted refuses a project directory that any VM can see through a mount: the VM's own declared
// mounts and the stored mounts of every other VM.
func checkProjectDirNotMounted(name, dir string, own []Mount) error {
	mounts := append([]Mount{}, own...)
	if all, err := List(); err == nil {
		for _, o := range all {
			if o.Name != name {
				mounts = append(mounts, o.Mounts...)
			}
		}
	}
	for _, m := range mounts {
		if within(m.Path, dir) {
			return fmt.Errorf("the project directory %s is inside the mount %s, so the VM could edit %s", dir, m.Path, ProjectFile)
		}
	}
	return nil
}

// OtherVMOfProject returns a VM other than name that is declared by the same project directory. Renaming a VM in
// asb.yaml would otherwise create a second VM and leave the first one orphaned, with its disk and perhaps running.
func OtherVMOfProject(name, dir string) (Spec, bool) {
	all, err := List()
	if err != nil {
		return Spec{}, false
	}
	for _, o := range all {
		if o.ProjectDir == dir && o.Name != name {
			return o, true
		}
	}
	return Spec{}, false
}

// NewSpec builds the persisted description of a VM that does not exist yet.
func (p Project) NewSpec(slot int) Spec {
	s := Spec{Slot: slot, HostGateway: DefaultGateway, Ports: PortsFor(slot), ProjectDir: p.Dir, BootstrapPending: true}
	s.Apply(p.Declared)
	s.DiskGiB = p.DiskGiB
	return s
}

// Apply copies a declaration onto the spec and keeps the runtime state (slot, ports, agents, published forwards).
func (s *Spec) Apply(d Declared) {
	s.Name, s.VMType, s.CPUs, s.MemoryGiB = d.Name, d.VMType, d.CPUs, d.MemoryGiB
	s.Mounts, s.Forwards, s.Allow, s.Autonomy, s.Upstream = d.Mounts, d.Forwards, d.Allow, d.Autonomy, d.Upstream
	s.Providers, s.DefaultProvider = d.Providers, d.DefaultProvider
	s.ClaudeSettings = d.ClaudeSettings
	s.FSCacheTrimSec = d.FSCacheTrimSec
	s.Packages = d.Packages
}

// MinFSCacheTrim keeps the timer from running so often that it slows the builds it is meant to help.
const MinFSCacheTrim = time.Minute

// Change says how much of a running VM an edit of asb.yaml touches.
type Change int

const (
	Unchanged   Change = iota
	ProfileOnly        // allow list or autonomy: the proxy reloads, the VM keeps running
	Restart            // mounts, forwards, CPUs, memory: Lima applies them at start
	Recreate           // VM type, disk: only a new VM has them
)

// Plan is the verdict of PlanFor and the reasons for it.
type Plan struct {
	Change  Change
	Reasons []string
}

// PlanFor compares the stored VM with what asb.yaml declares now.
func PlanFor(stored Spec, d Declared) Plan {
	var p Plan
	raise := func(c Change, why string) {
		if c > p.Change {
			p.Change = c
		}
		p.Reasons = append(p.Reasons, why)
	}
	if stored.EffectiveVMType() != d.VMType {
		raise(Recreate, fmt.Sprintf("vm_type %s -> %s", stored.EffectiveVMType(), d.VMType))
	}
	if stored.DiskGiB != d.DiskGiB {
		raise(Recreate, fmt.Sprintf("disk %dGiB -> %dGiB", stored.DiskGiB, d.DiskGiB))
	}
	if stored.CPUs != d.CPUs {
		raise(Restart, fmt.Sprintf("cpus %d -> %d", stored.CPUs, d.CPUs))
	}
	if stored.MemoryGiB != d.MemoryGiB {
		raise(Restart, fmt.Sprintf("memory %dGiB -> %dGiB", stored.MemoryGiB, d.MemoryGiB))
	}
	if !sameSet(mountKeys(stored.Mounts), mountKeys(d.Mounts)) {
		raise(Restart, "mounts changed")
	}
	if !sameSet(forwardKeys(stored.Forwards), forwardKeys(d.Forwards)) {
		raise(Restart, "forwards changed")
	}
	if stored.FSCacheTrimSec != d.FSCacheTrimSec {
		raise(Restart, "fs_cache_trim changed") // a root provision script installs the timer; Lima runs it at start
	}
	if !sameSet(stored.Packages, d.Packages) {
		raise(Restart, "packages changed") // a root provision script installs them; Lima runs it at start
	}
	if !sameSet(stored.Allow, d.Allow) {
		raise(ProfileOnly, "allow list changed")
	}
	if stored.Upstream != d.Upstream {
		raise(ProfileOnly, "upstream proxy changed")
	}
	if stored.Autonomy != d.Autonomy {
		raise(ProfileOnly, "autonomy changed")
	}
	if !sameJSON(stored.ClaudeSettings, d.ClaudeSettings) {
		raise(ProfileOnly, "claude_settings changed")
	}
	if !reflect.DeepEqual(emptyIfNil(stored.Providers), emptyIfNil(d.Providers)) {
		raise(ProfileOnly, "providers changed")
	}
	if effectiveDefaultProvider(stored.DefaultProvider) != d.DefaultProvider {
		raise(ProfileOnly, "default_provider changed")
	}
	return p
}

func mountKeys(ms []Mount) []string {
	var k []string
	for _, m := range ms {
		k = append(k, fmt.Sprintf("%s|%s|%t", m.Path, m.MountPoint(), m.Writable))
	}
	return k
}

func forwardKeys(fs []Forward) []string {
	var k []string
	for _, f := range fs {
		k = append(k, fmt.Sprintf("%d:%d", f.Guest, f.Host))
	}
	return k
}

func sameSet(a, b []string) bool {
	a, b = append([]string{}, a...), append([]string{}, b...)
	sort.Strings(a)
	sort.Strings(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// NewForwards returns the forwards of d that the stored VM does not have yet.
func NewForwards(stored Spec, d Declared) []Forward {
	have := map[string]bool{}
	for _, k := range forwardKeys(stored.Forwards) {
		have[k] = true
	}
	var out []Forward
	for _, f := range d.Forwards {
		if !have[fmt.Sprintf("%d:%d", f.Guest, f.Host)] {
			out = append(out, f)
		}
	}
	return out
}

// LimaEditArgs are the "limactl edit" arguments that bring an existing instance in line with the spec. Lima runs an
// instance from its own copy of the definition, so rendering asb's copy again would change nothing. Only the settings
// asb.yaml controls are set; the provision scripts that lock the VM down are left alone.
func (s Spec) LimaEditArgs() ([]string, error) {
	type lmount struct {
		Location   string `json:"location"`
		MountPoint string `json:"mountPoint"`
		Writable   bool   `json:"writable"`
	}
	mounts := []lmount{}
	for _, m := range s.Mounts {
		mounts = append(mounts, lmount{m.Path, m.MountPoint(), m.Writable})
	}
	type lforward struct {
		GuestPort      int    `json:"guestPort,omitempty"`
		HostPort       int    `json:"hostPort,omitempty"`
		HostIP         string `json:"hostIP,omitempty"`
		GuestPortRange []int  `json:"guestPortRange,omitempty"`
		Ignore         bool   `json:"ignore,omitempty"`
	}
	forwards := []lforward{}
	for _, f := range s.Forwards {
		forwards = append(forwards, lforward{GuestPort: f.Guest, HostPort: f.Host, HostIP: f.HostIP()})
	}
	forwards = append(forwards, lforward{GuestPortRange: []int{1, 65535}, Ignore: true})
	mj, err := json.Marshal(mounts)
	if err != nil {
		return nil, err
	}
	fj, err := json.Marshal(forwards)
	if err != nil {
		return nil, err
	}
	fscache, err := s.FSCacheScript()
	if err != nil {
		return nil, err
	}
	fsj, err := json.Marshal(map[string]string{"mode": "system", "script": fscache})
	if err != nil {
		return nil, err
	}
	packages, err := s.PackagesScript()
	if err != nil {
		return nil, err
	}
	pkj, err := json.Marshal(map[string]string{"mode": "system", "script": packages})
	if err != nil {
		return nil, err
	}
	return []string{
		"--set", ".mounts = " + string(mj),
		"--set", fmt.Sprintf(".provision[%d] = %s", PackagesProvisionIndex, pkj),
		// Only this entry of the provision list: the lockdown scripts before it stay exactly as the VM was created.
		"--set", fmt.Sprintf(".provision[%d] = %s", FSCacheProvisionIndex, fsj),
		"--set", ".portForwards = " + string(fj),
		"--set", fmt.Sprintf(".cpus = %d", s.CPUs),
		"--set", fmt.Sprintf(".memory = \"%dGiB\"", s.MemoryGiB),
	}, nil
}

// InitProject writes a commented asb.yaml into dir (created if missing) and refuses to overwrite one. The file is
// loaded back before it is kept, so asb never leaves behind a file that asb up would reject.
func InitProject(dir, name string, mounts, mountsRO []string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	path := filepath.Join(real, ProjectFile)
	if _, err := os.Stat(path); err == nil {
		return "", fmt.Errorf("%s already exists", path)
	}
	if err := os.WriteFile(path, []byte(projectTemplate(name, mounts, mountsRO)), 0o644); err != nil {
		return "", err
	}
	if _, err := LoadProject(real); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

func projectTemplate(name string, mounts, mountsRO []string) string {
	list := func(key string, paths []string, example string) string {
		if len(paths) == 0 {
			return "# " + key + ": [" + example + "]\n"
		}
		var q []string
		for _, p := range paths {
			q = append(q, strconv.Quote(p))
		}
		return key + ": [" + strings.Join(q, ", ") + "]\n"
	}
	nameLine := "# name: myproj             # default: the name of this directory\n"
	if name != "" {
		nameLine = "name: " + name + "\n"
	}
	return "# asb.yaml: declares one sandbox VM. Keep this directory out of every mount.\n" +
		"# Edit it and run `asb up` again to apply (mounts, forwards, cpus and memory restart the VM).\n" +
		nameLine +
		"# cpus: 2\n# memory: 4                # GiB\n# disk: 40                 # GiB, fixed once the VM exists\n# vm_type: vz              # or qemu (older macOS, Intel Macs without vz)\n" +
		"# Directories of the host the VM can see, at the same path. ~ and paths relative to this directory work.\n" +
		"# \"host:guest\" mounts one at another path in the VM (guest: absolute, under /home/USER/..., /mnt, /opt, /srv).\n" +
		list("mounts", mounts, "~/src/app") +
		list("mounts_ro", mountsRO, "~/src/reference") +
		"# upstream: http://localhost:3128   # proxy the host's asb proxy uses to reach the internet (resolved on the host); direct = none\n" +
		"# tools: [ast-grep, mise]   # installed into the VM by asb up when missing (this is the default; [] for none)\n" +
		"# mise_tools: [yq]   # installed with mise use -g by asb up when missing, also in a new VM; needs allow_presets: [mise]\n" +
		"# packages: [libxml2-utils]   # apt packages, installed at the start after you edit this (the VM restarts once); never removed\n" +
		"# allow_presets: [mise, npm]   # " + presetNamesList() + "\n" +
		"# allow: ['^github\\.com$:443']\n" +
		"# forwards: [\"443:443\"]        # guest:host\n" +
		"# autonomy: ask               # " + strings.Join(AutonomyLevels, ", ") + "\n" +
		"# claude_settings:            # merged into Claude Code's settings.json in the VM at every asb up\n" +
		"#   attribution: {commit: \"\", pr: \"\"}\n"
}

func presetNamesList() string {
	var n []string
	for k := range AllowPresets {
		n = append(n, k)
	}
	sort.Strings(n)
	return strings.Join(n, ", ")
}

func emptyIfNil(m map[string]Provider) map[string]Provider {
	if m == nil {
		return map[string]Provider{}
	}
	return m
}

// effectiveDefaultProvider reads a VM stored before providers existed as SaaS.
func effectiveDefaultProvider(s string) string {
	if s == "" {
		return SaaS
	}
	return s
}

// sameJSON compares two values by their JSON form: the stored spec went through JSON (numbers became float64), the
// declaration came from YAML (integers), and reflect.DeepEqual would call them different at every "asb up".
func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

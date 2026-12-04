// Package wt holds the pure parts of worktree environments: naming, the compose override that drops host port
// publishing, and the edge router's dynamic configuration. Everything that touches a VM lives in cmd/asb.
package wt

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

var nonName = regexp.MustCompile(`[^a-z0-9]+`)

// Sanitize turns a branch or repository name into a DNS- and compose-safe label ("feature/Login_2" -> "feature-login-2").
func Sanitize(s string) (string, error) {
	n := strings.Trim(nonName.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if n == "" {
		return "", fmt.Errorf("%q has no usable characters (use letters and digits)", s)
	}
	if len(n) > 30 {
		n = strings.Trim(n[:30], "-")
	}
	return n, nil
}

// Env is the per-worktree environment passed to compose.
type Env struct {
	Project string // COMPOSE_PROJECT_NAME: <repo>-<wt>
	Name    string // WT_NAME
	Domain  string // WT_DOMAIN: <wt>.<repo>.localhost
}

// NewEnv derives the names for a worktree. The repository is part of the project name because one VM can hold several.
// domain is the base of the host names ("" = <repo>.localhost); it must end in .localhost so that a project cannot
// make asb route a real domain to a container.
//
// alias, when given, replaces the worktree's name as the first label of the host names, so that a long branch can be
// reached as ticket-1234.myapp.localhost; the directory and the compose project keep the worktree's own name.
func NewEnv(repo, wt, domain, alias string) (Env, error) {
	r, err := Sanitize(repo)
	if err != nil {
		return Env{}, fmt.Errorf("repository name: %w", err)
	}
	w, err := Sanitize(wt)
	if err != nil {
		return Env{}, fmt.Errorf("worktree name: %w", err)
	}
	label := w
	if alias != "" {
		if label, err = Sanitize(alias); err != nil {
			return Env{}, fmt.Errorf("alias: %w", err)
		}
	}
	if domain == "" {
		domain = r + ".localhost"
	}
	if err := CheckDomainBase(domain); err != nil {
		return Env{}, err
	}
	return Env{Project: r + "-" + w, Name: w, Domain: label + "." + domain}, nil
}

// CheckDomainBase accepts a host name below .localhost, such as example.localhost.
func CheckDomainBase(d string) error {
	if !strings.HasSuffix(d, ".localhost") || strings.HasPrefix(d, "*") || !ValidHost(d) {
		return fmt.Errorf("domain %q must be a host name ending in .localhost, for example myapp.localhost", d)
	}
	return nil
}

// File is the content of .data/worktree.env.
func (e Env) File() string {
	return fmt.Sprintf("COMPOSE_PROJECT_NAME=%s\nWT_NAME=%s\nWT_DOMAIN=%s\n", e.Project, e.Name, e.Domain)
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// reservedEnvPrefixes and reservedEnv are names a project's worktree.yaml may not set: the ones asb writes itself,
// and the ones that change how a shell or a program starts. worktree.env is read by compose and also sourced by
// asb-wt-env, so a name here would reach both.
var (
	reservedEnvPrefixes = []string{"COMPOSE_", "WT_", "ASB_", "LD_", "DYLD_", "BASH_"}
	reservedEnv         = []string{"PATH", "HOME", "SHELL", "ENV", "IFS", "PS4", "PROMPT_COMMAND", "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT"}
)

// CheckEnvVar says whether worktree.yaml may set name to value.
func CheckEnvVar(name, value string) error {
	if !envName.MatchString(name) {
		return fmt.Errorf("env: %q is not a variable name", name)
	}
	for _, p := range reservedEnvPrefixes {
		if strings.HasPrefix(name, p) {
			return fmt.Errorf("env: %s is managed by asb (names starting with %s)", name, p)
		}
	}
	for _, r := range reservedEnv {
		if name == r {
			return fmt.Errorf("env: %s changes how programs start and cannot be set here", name)
		}
	}
	if strings.ContainsAny(value, "'\n\r\x00") {
		return fmt.Errorf("env: the value of %s must be one line without a single quote", name)
	}
	return nil
}

// Expand replaces ${WT_NAME}, ${WT_DOMAIN} and ${COMPOSE_PROJECT_NAME} in s. Anything else is left as it is.
func (e Env) Expand(s string) string {
	return strings.NewReplacer("${WT_NAME}", e.Name, "${WT_DOMAIN}", e.Domain, "${COMPOSE_PROJECT_NAME}", e.Project).Replace(s)
}

// FileWith is File plus the project's own variables, for example SSO_FQDN: sso.${WT_DOMAIN}. The values are expanded
// here and written in single quotes, which compose reads literally and a shell does not interpret.
func (e Env) FileWith(extra map[string]string) (string, error) {
	var b strings.Builder
	b.WriteString(e.File())
	names := make([]string, 0, len(extra))
	for n := range extra {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		v := e.Expand(extra[n])
		if err := CheckEnvVar(n, v); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "%s='%s'\n", n, v)
	}
	return b.String(), nil
}

// Port is one published port of a compose service, as printed by `docker compose config --format json`.
type Port struct {
	Target    int
	Published int
}

// ComposeConfig extracts the published ports per service from `docker compose config --format json`.
func ComposeConfig(js []byte) (map[string][]Port, error) {
	var c struct {
		Services map[string]struct {
			Ports []struct {
				Target    int             `json:"target"`
				Published json.RawMessage `json:"published"`
			} `json:"ports"`
		} `json:"services"`
	}
	if err := json.Unmarshal(js, &c); err != nil {
		return nil, fmt.Errorf("compose config is not valid JSON: %w", err)
	}
	out := map[string][]Port{}
	for name, s := range c.Services {
		for _, p := range s.Ports {
			var pub int
			// "published" is a string ("443") or a number depending on the compose version; ranges and empty values are ignored.
			if _, err := fmt.Sscanf(strings.Trim(string(p.Published), `"`), "%d", &pub); err != nil || pub == 0 {
				continue
			}
			out[name] = append(out[name], Port{Target: p.Target, Published: pub})
		}
	}
	return out, nil
}

// Override returns a compose override that removes host port publishing from every service that publishes one.
// Two worktrees cannot both publish the same host port; the edge router reaches the entry service over the network.
func Override(ports map[string][]Port) string {
	var names []string
	for n, p := range ports {
		if len(p) > 0 {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("# Generated by asb: host port publishing is dropped so that worktrees can run side by side.\nservices:\n")
	if len(names) == 0 {
		return "# Generated by asb: nothing to override.\nservices: {}\n"
	}
	for _, n := range names {
		fmt.Fprintf(&b, "  %s:\n    ports: !reset []\n", n)
	}
	return b.String()
}

// Entry is the service that answers on the worktree's own 80/443 and that the edge router forwards to.
type Entry struct {
	Service string
	HTTPS   int // container port that was published as 443, or 0
	HTTP    int // container port that was published as 80, or 0
}

// FindEntry picks the entry service: the configured one, else the service that publishes 443 (or, failing that, 80).
func FindEntry(ports map[string][]Port, configured string) (Entry, error) {
	pick := func(name string) Entry {
		e := Entry{Service: name}
		for _, p := range ports[name] {
			switch p.Published {
			case 443:
				e.HTTPS = p.Target
			case 80:
				e.HTTP = p.Target
			}
		}
		return e
	}
	if configured != "" {
		e := pick(configured)
		if e.HTTPS == 0 && e.HTTP == 0 {
			return Entry{}, fmt.Errorf("entry service %q does not publish port 80 or 443", configured)
		}
		return e, nil
	}
	var names []string
	for n := range ports {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, want := range []int{443, 80} {
		for _, n := range names {
			if e := pick(n); (want == 443 && e.HTTPS != 0) || (want == 80 && e.HTTP != 0) {
				return e, nil
			}
		}
	}
	return Entry{}, fmt.Errorf("no service publishes port 80 or 443; set entry in .asb/worktree.yaml")
}

// Registration is what the edge router needs to know about a running worktree.
type Registration struct {
	ID        string   `json:"id,omitempty"`   // names the routers and the file; the project when empty
	Host      string   `json:"host,omitempty"` // host pattern ("app.example.com" or "*.example.com"); the domain and its subdomains when empty
	Project   string   `json:"project"`
	Name      string   `json:"name"`
	Domain    string   `json:"domain"`
	Dir       string   `json:"dir"`
	Service   string   `json:"service,omitempty"` // the entry service of a worktree; its running container is looked up when the router is synced
	Container string   `json:"container"`
	Networks  []string `json:"networks"`
	HTTPS     int      `json:"https"`
	HTTP      int      `json:"http"`
}

// EdgeDynamic renders the Traefik dynamic configuration for one worktree: TLS passthrough by SNI on 443 (the worktree
// terminates TLS itself) and a Host router on 80.
func EdgeDynamic(r Registration) string {
	re := HostPattern(r.Host, r.Domain)
	r.Project = r.Key()
	var b strings.Builder
	if r.HTTPS != 0 {
		fmt.Fprintf(&b, "tcp:\n  routers:\n    %[1]s-tls:\n      entryPoints: [websecure]\n      rule: \"HostSNIRegexp(`%[2]s`)\"\n      tls:\n        passthrough: true\n      service: %[1]s-tls\n  services:\n    %[1]s-tls:\n      loadBalancer:\n        servers:\n          - address: \"%[3]s:%[4]d\"\n", r.Project, re, r.Container, r.HTTPS)
	}
	if r.HTTP != 0 {
		fmt.Fprintf(&b, "http:\n  routers:\n    %[1]s-web:\n      entryPoints: [web]\n      rule: \"HostRegexp(`%[2]s`)\"\n      service: %[1]s-web\n  services:\n    %[1]s-web:\n      loadBalancer:\n        servers:\n          - url: \"http://%[3]s:%[4]d\"\n", r.Project, re, r.Container, r.HTTP)
	}
	return b.String()
}

// ComposeFiles chooses the compose files of a project from the names that exist, in compose's own precedence, plus the
// matching override file. exists reports whether a file is present in the worktree.
func ComposeFiles(configured []string, exists func(string) bool) []string {
	if len(configured) > 0 {
		return configured
	}
	for _, base := range []string{"compose", "docker-compose"} {
		for _, ext := range []string{".yaml", ".yml"} {
			if exists(base + ext) {
				out := []string{base + ext}
				for _, oe := range []string{".override.yaml", ".override.yml"} {
					if exists(base + oe) {
						out = append(out, base+oe)
						break
					}
				}
				return out
			}
		}
	}
	return nil
}

// EnvFiles chooses the env files compose reads for a worktree, relative to it and in precedence order (a later file
// wins). Configured files are used as given. Otherwise it is compose's own default: the .env in the directory of the
// first compose file; failing that the one at the worktree's root, which is what asb always used. asb adds the
// worktree's own file last.
func EnvFiles(configured, composeFiles []string, exists func(string) bool) []string {
	if len(configured) > 0 {
		return configured
	}
	if len(composeFiles) > 0 {
		if beside := path.Join(path.Dir(composeFiles[0]), ".env"); exists(beside) {
			return []string{beside}
		}
	}
	if exists(".env") {
		return []string{".env"}
	}
	return nil
}

var safeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// SafeName reports whether s is fit to be used as a container, network or project name in generated configuration.
// Names that come back from docker may have been chosen by whatever runs in the sandbox, so they are checked before
// they reach a YAML file or a shell command.
func SafeName(s string) bool { return safeName.MatchString(s) }

// Valid reports whether every name in the registration is safe to render.
func (r Registration) Valid() error {
	for _, n := range append([]string{r.Key(), r.Project, r.Container}, r.Networks...) {
		if !SafeName(n) {
			return fmt.Errorf("unsafe name %q", n)
		}
	}
	return nil
}

// Key is the identity of a registration: its ID, else its project.
func (r Registration) Key() string {
	if r.ID != "" {
		return r.ID
	}
	return r.Project
}

// HostPattern returns the regular expression (already escaped for a double-quoted YAML string) that matches the
// registration's host names: the pattern when there is one ("*." matches any subdomain, not the apex), else the
// domain and everything below it.
func HostPattern(host, domain string) string {
	esc := func(s string) string { return strings.ReplaceAll(regexp.QuoteMeta(s), `\`, `\\`) }
	switch {
	case host == "":
		return "^(.+\\\\.)?" + esc(domain) + "$"
	case strings.HasPrefix(host, "*."):
		return "^.+\\\\." + esc(host[2:]) + "$"
	}
	return "^" + esc(host) + "$"
}

var hostRe = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// ValidHost reports whether s is a host name or a "*." wildcard fit to be placed in a router rule.
func ValidHost(s string) bool { return len(s) <= 253 && hostRe.MatchString(s) }

// RuleID derives a stable, file-name-safe identity for a host and port.
func RuleID(host string, port int) string {
	h := strings.ReplaceAll(strings.ReplaceAll(host, "*", "wild"), ".", "-")
	return fmt.Sprintf("r-%s-%d", h, port)
}

// Aliases are the host names that containers on the project's networks must resolve to the router, so that a service
// calling its own public name (an issuer URL, say) reaches itself through the router. A wildcard cannot be aliased.
func (r Registration) Aliases() []string {
	h := r.Host
	if h == "" {
		h = r.Domain
	}
	if h == "" || strings.HasPrefix(h, "*") || !strings.Contains(h, ".") || !ValidHost(h) {
		return nil
	}
	return []string{h}
}

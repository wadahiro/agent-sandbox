package proxy

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

// Config is the configuration for the whole proxy. The caller must specify all credential and CA storage locations explicitly (there are no defaults).
type Config struct {
	CA CAConfig `json:"ca"`
	// Upstream is the upstream proxy shared by all profiles (for corporate networks). It can be overridden per profile.
	Upstream *UpstreamConfig `json:"upstream"`
	// UpstreamCAFiles lists root CAs that are added to the system roots when verifying upstream (LLM API, etc.) certificates.
	// Use this in environments where a corporate proxy re-signs TLS. There is no setting to disable verification.
	UpstreamCAFiles []string `json:"upstream_ca_files"`
	// Chain maps host names (regular expressions) to upstream proxies. It is shared by all profiles and is evaluated after each profile's own chain.
	// Rules are evaluated from the top and the first match wins. If proxy is "direct", that host is connected to directly.
	// Hosts that match no rule use upstream (the default), or connect directly if that is not set either.
	Chain    []ChainConfig   `json:"chain"`
	Profiles []ProfileConfig `json:"profiles"`
	// ProfilesDir holds one <name>.json (a ProfileConfig) per VM; it is read at start-up and on every reload (SIGHUP).
	ProfilesDir string `json:"profiles_dir"`
}

// UpstreamConfig is an upstream proxy. proxy is one of http:// https:// socks5:// socks5h://
// (user:pass@ is also allowed and is never logged). Specifying "direct" in a profile disables the global setting and connects directly.
// Destinations reached through an upstream proxy are resolved by the proxy, so the destination IP is not checked
// (the host name allow list is the line of defense).
type UpstreamConfig struct {
	Proxy string `json:"proxy"`
	// AuthFile is a file (mode 600) containing "user:pass" on a single line, so the password need not be written in the config.
	// If the URL contains user:pass@, that takes precedence. HTTP(S) uses Basic auth; SOCKS5 uses username/password auth.
	// NTLM/Kerberos (Negotiate) is not supported (specify a local relay such as cntlm or px as the upstream).
	AuthFile string   `json:"auth_file"`
	NoProxy  []string `json:"no_proxy"` // regular expression (add anchors yourself). Matching hosts connect directly without the upstream
}

type CAConfig struct {
	Dir string `json:"dir"` // required. Do not place it under the home directory or a repository (the VM could read it)
	// If NameConstraints is true, the CA's issuable domains are restricted to the hosts subject to injection.
	NameConstraints bool `json:"name_constraints"`
	// PermittedDNS pins the domains the CA may issue for (name constraints). When empty and NameConstraints
	// is true, the hosts of the https inject rules are used instead.
	PermittedDNS []string `json:"permitted_dns"`
}

// ProfileConfig corresponds to one VM (listening port). VMs are identified by port.
type ProfileConfig struct {
	Name   string `json:"name"`
	Listen string `json:"listen"` // loopback only. Example: 127.0.0.1:18888
	// Transparent is transparent mode (the VM's iptables DNATs 80/443/53 here). Disabled if omitted.
	Transparent *TransparentConfig `json:"transparent"`
	Upstream    *UpstreamConfig    `json:"upstream"` // if omitted, the global upstream is used
	Allow       []AllowConfig      `json:"allow"`
	Chain       []ChainConfig      `json:"chain"`
	Inject      []InjectConfig     `json:"inject"`
}

// TransparentConfig holds the transparent mode listeners (all loopback). They are reachable from the VM through the host's gateway
// address. The destination is determined by SNI for TLS and by the Host header for plain HTTP.
// DNS returns a dummy IP only for allowed hosts and NXDOMAIN for everything else (the upstream DNS is not used).
type TransparentConfig struct {
	TLSListen  string `json:"tls_listen"`  // DNAT target for port 443
	HTTPListen string `json:"http_listen"` // DNAT target for port 80
	DNSListen  string `json:"dns_listen"`  // DNAT target for port 53 (UDP/TCP)
	AnswerIP   string `json:"answer_ip"`   // A record for allowed hosts. Defaults to 198.18.0.1
}

// AllowConfig permits SNI/host names (passthrough). Host is a regular expression (add anchors yourself).
type AllowConfig struct {
	Host    string `json:"host"`
	Ports   []int  `json:"ports"` // defaults to [443, 80]
	Private bool   `json:"private"`
}

// ChainConfig routes connections to matching hosts through an upstream HTTP proxy.
type ChainConfig struct {
	Host     string `json:"host"` // regular expression
	Proxy    string `json:"proxy"`
	AuthFile string `json:"auth_file"`
}

// InjectConfig describes a credential replacement target (fixed host).
type InjectConfig struct {
	Host      string      `json:"host"`   // exact match
	Port      int         `json:"port"`   // defaults to https=443 / http=80
	Scheme    string      `json:"scheme"` // "https" (decrypt and inject) | "http" (inject in plain forwarding)
	DummyFile string      `json:"dummy_file"`
	Token     TokenConfig `json:"token"`
	Paths     []string    `json:"paths"` // allowed paths (deny by default). A trailing * means prefix match
	// OwnAuthPaths are the allowed paths on which a request may carry a credential other than the dummy. It is
	// passed through unchanged (the dummy is still swapped for the real token). Same pattern syntax as Paths.
	OwnAuthPaths []string `json:"own_auth_paths,omitempty"`
	Private      bool     `json:"private"`
}

type TokenConfig struct {
	Kind string `json:"kind"` // "claude-oauth" | "bearer-file"
	Path string `json:"path"`
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if c.ProfilesDir != "" {
		files, err := filepath.Glob(filepath.Join(c.ProfilesDir, "*.json"))
		if err != nil {
			return nil, err
		}
		sort.Strings(files)
		for _, f := range files {
			pb, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			var pc ProfileConfig
			if err := json.Unmarshal(pb, &pc); err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			c.Profiles = append(c.Profiles, pc)
		}
	}
	return &c, c.Validate()
}

func (c *Config) Validate() error {
	if c.CA.Dir == "" {
		return fmt.Errorf("ca.dir is required")
	}
	if len(c.Profiles) == 0 && c.ProfilesDir == "" {
		return fmt.Errorf("profiles is empty")
	}
	if _, err := newUpstreamSel(c.Upstream); err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	if _, err := buildChain(c.Chain); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, p := range c.Profiles {
		if p.Upstream != nil && p.Upstream.Proxy != "direct" {
			if _, err := newUpstreamSel(p.Upstream); err != nil {
				return fmt.Errorf("profile %q: upstream: %w", p.Name, err)
			}
		}
		host, _, err := net.SplitHostPort(p.Listen)
		if err != nil {
			return fmt.Errorf("profile %q: listen: %w", p.Name, err)
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("profile %q: listen must be loopback only (%s)", p.Name, p.Listen)
		}
		if _, port, _ := net.SplitHostPort(p.Listen); port != "0" { // port 0 means "pick a free port"
			if seen[p.Listen] {
				return fmt.Errorf("duplicate listen: %s", p.Listen)
			}
			seen[p.Listen] = true
		}
		if t := p.Transparent; t != nil {
			for _, a := range []string{t.TLSListen, t.HTTPListen, t.DNSListen} {
				if a == "" {
					continue
				}
				h, _, err := net.SplitHostPort(a)
				if ip := net.ParseIP(h); err != nil || ip == nil || !ip.IsLoopback() {
					return fmt.Errorf("profile %q: transparent listeners must be loopback only (%s)", p.Name, a)
				}
			}
			if t.AnswerIP != "" && net.ParseIP(t.AnswerIP) == nil {
				return fmt.Errorf("profile %q: invalid transparent.answer_ip", p.Name)
			}
		}
		for _, a := range p.Allow {
			if _, err := regexp.Compile(a.Host); err != nil {
				return fmt.Errorf("profile %q: allow %q: %w", p.Name, a.Host, err)
			}
		}
		if _, err := buildChain(p.Chain); err != nil {
			return fmt.Errorf("profile %q: %w", p.Name, err)
		}
		for _, in := range p.Inject {
			if in.Scheme != "https" && in.Scheme != "http" {
				return fmt.Errorf("profile %q: inject %q: scheme must be https|http", p.Name, in.Host)
			}
			if in.Host == "" || in.DummyFile == "" || in.Token.Path == "" || len(in.Paths) == 0 {
				return fmt.Errorf("profile %q: inject %q: host/dummy_file/token.path/paths are required", p.Name, in.Host)
			}
			if in.Token.Kind != "claude-oauth" && in.Token.Kind != "bearer-file" {
				return fmt.Errorf("profile %q: inject %q: invalid token.kind", p.Name, in.Host)
			}
		}
	}
	return nil
}

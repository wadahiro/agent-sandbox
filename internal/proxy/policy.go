package proxy

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
)

type allowRule struct {
	re      *regexp.Regexp
	ports   map[int]bool
	private bool
}

type chainRule struct {
	re *regexp.Regexp
	up *upstreamRef
}

// upstreamRef is a single upstream proxy (the URL and the source of its proxy credentials).
type upstreamRef struct {
	u        *url.URL
	authFile string // a single "user:pass" line. Re-read on every use (can be replaced without a restart)
}

// resolve returns a copy of the URL with credentials attached. user:pass@ in the URL takes precedence; otherwise authFile is read.
func (r *upstreamRef) resolve() (*url.URL, error) {
	u := *r.u
	if u.User != nil || r.authFile == "" {
		return &u, nil
	}
	b, err := os.ReadFile(r.authFile)
	if err != nil {
		return nil, fmt.Errorf("proxy auth file: %w", err)
	}
	user, pass, ok := strings.Cut(strings.TrimRight(string(b), "\r\n"), ":")
	if !ok || user == "" {
		return nil, errors.New("proxy auth file must be in user:pass format")
	}
	u.User = url.UserPassword(user, pass)
	return &u, nil
}

func normHost(h string) string { return strings.TrimSuffix(strings.ToLower(h), ".") }

func newAllowRules(cs []AllowConfig) []allowRule {
	var out []allowRule
	for _, c := range cs {
		ports := map[int]bool{}
		if len(c.Ports) == 0 {
			ports[443], ports[80] = true, true
		}
		for _, p := range c.Ports {
			ports[p] = true
		}
		out = append(out, allowRule{re: regexp.MustCompile(c.Host), ports: ports, private: c.Private})
	}
	return out
}

func allowed(rules []allowRule, host string, port int) (allowRule, bool) {
	host = normHost(host)
	for _, r := range rules {
		if r.re.MatchString(host) && r.ports[port] {
			return r, true
		}
	}
	return allowRule{}, false
}

// chainFor returns the upstream proxy configured for a host by the per-host chain rules. nil if nothing matches.
// If the matching rule is "direct", it returns (nil, true, nil) (the global upstream is not used).
func chainFor(rules []chainRule, host string) (u *url.URL, matched bool, err error) {
	host = normHost(host)
	for _, r := range rules {
		if r.re.MatchString(host) {
			if r.up == nil {
				return nil, true, nil
			}
			u, err := r.up.resolve()
			return u, true, err
		}
	}
	return nil, false, nil
}

// buildChain converts the chain configuration into rules evaluated from the top. If proxy is "direct", connect directly.
func buildChain(cs []ChainConfig) ([]chainRule, error) {
	var out []chainRule
	for _, c := range cs {
		re, err := regexp.Compile(c.Host)
		if err != nil {
			return nil, fmt.Errorf("chain %q: %w", c.Host, err)
		}
		if c.Proxy == "direct" {
			out = append(out, chainRule{re: re})
			continue
		}
		u, err := parseProxyURL(c.Proxy)
		if err != nil {
			return nil, fmt.Errorf("chain %q: %w", c.Host, err)
		}
		out = append(out, chainRule{re: re, up: &upstreamRef{u: u, authFile: c.AuthFile}})
	}
	return out, nil
}

func mustRegexp(s string) *regexp.Regexp { return regexp.MustCompile(s) }

// parseProxyURL validates the URL of an upstream proxy. The port is required.
func parseProxyURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL: %w", err)
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("proxy scheme must be http|https|socks5|socks5h (%q)", u.Scheme)
	}
	if u.Hostname() == "" || u.Port() == "" {
		return nil, fmt.Errorf("proxy must be specified as host:port (%s)", u.Redacted())
	}
	return u, nil
}

// upstreamSel decides which hosts go through which upstream proxy.
type upstreamSel struct {
	ref     *upstreamRef
	noProxy []*regexp.Regexp
}

func newUpstreamSel(c *UpstreamConfig) (*upstreamSel, error) {
	if c == nil || c.Proxy == "" || c.Proxy == "direct" {
		return &upstreamSel{}, nil
	}
	u, err := parseProxyURL(c.Proxy)
	if err != nil {
		return nil, err
	}
	sel := &upstreamSel{ref: &upstreamRef{u: u, authFile: c.AuthFile}}
	for _, n := range c.NoProxy {
		re, err := regexp.Compile(n)
		if err != nil {
			return nil, fmt.Errorf("no_proxy %q: %w", n, err)
		}
		sel.noProxy = append(sel.noProxy, re)
	}
	return sel, nil
}

// For returns the upstream proxy to use for connections to host (nil means connect directly).
func (u *upstreamSel) For(host string) (*url.URL, error) {
	if u == nil || u.ref == nil {
		return nil, nil
	}
	host = normHost(host)
	for _, re := range u.noProxy {
		if re.MatchString(host) {
			return nil, nil
		}
	}
	return u.ref.resolve()
}

func (u *upstreamSel) addr() string {
	if u == nil || u.ref == nil {
		return ""
	}
	return u.ref.u.Host
}

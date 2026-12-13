// Package proxy is a single-process egress proxy for agent sandbox VMs.
//   - CONNECT to allowed hosts is passed through without decrypting TLS (host name allow list only).
//   - Only hosts subject to credential injection (LLM APIs) are decrypted, and the dummy token held by the VM is replaced with the real token.
//   - Plain HTTP forwarding can also use the same injection rules and chaining to an upstream proxy.
//   - VMs are identified by listening port (profile).
package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type tokenKey struct{}
type privateKey struct{}

type Server struct {
	cfg *Config
	log *slog.Logger

	// ---- For injection from tests only (cannot be set via the config file or environment variables) ----
	AllowLoopback bool                                                               // allow connections to loopback
	UpstreamRoots *x509.CertPool                                                     // roots used to verify upstream certificates
	TestDial      func(ctx context.Context, host string, port int) (net.Conn, error) // override of the destination for injection targets (https)
	OAuth         OAuthEndpoint                                                      // override of the refresh endpoint

	ca       *CA
	tokens   *tokenRegistry
	dial     *dialer
	upstream *upstreamSel   // global upstream proxy
	roots    *x509.CertPool // roots used to verify upstream certificates (system + additional)
	mu       sync.Mutex
	running  map[string]*runningProfile // by profile name
	addrs    map[string]string
}

// runningProfile is one profile together with everything that has to be closed when it is removed.
type runningProfile struct {
	p       *profile
	hash    string
	servers []*http.Server
	closers []io.Closer
}

func (rp *runningProfile) close() {
	for _, srv := range rp.servers {
		srv.Close()
	}
	for _, c := range rp.closers {
		c.Close()
	}
}

func New(cfg *Config, log *slog.Logger) *Server {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{cfg: cfg, log: log}
}

// CA issues certificates for the hosts subject to injection. Only the agent's process should trust it.
func (s *Server) CA() *CA { return s.ca }

type injectRule struct {
	host    string
	port    int
	scheme  string
	dummy   string
	tok     TokenSource
	paths   []string
	ownAuth []string // see InjectConfig.OwnAuthPaths
	private bool
	handler http.Handler // https only (relays the decrypted request upstream)
}

type profile struct {
	s       *Server
	name    string
	log     *slog.Logger
	allow   []allowRule
	chain   []chainRule
	up      *upstreamSel // upstream proxy for this profile (the global setting if unspecified)
	inject  []*injectRule
	plainRP *httputil.ReverseProxy
	plainTr *http.Transport
}

// Start starts every profile. It returns profile name -> listening address
// (plus "<profile>.tls", ".http" and ".dns" for transparent listeners).
func (s *Server) Start() (map[string]string, error) {
	roots, err := s.loadRoots()
	if err != nil {
		return nil, err
	}
	s.roots = roots
	s.dial = &dialer{allowLoopback: s.AllowLoopback, roots: roots}
	if s.upstream, err = newUpstreamSel(s.cfg.Upstream); err != nil {
		return nil, err
	}
	ep := s.OAuth
	if ep.URL == "" {
		ep = ClaudeOAuth
	}
	s.tokens = &tokenRegistry{m: map[string]TokenSource{}, ep: ep, log: s.log, roots: roots,
		proxy: func(host string) (*url.URL, error) { return s.upstream.For(host) }}

	permitted := s.cfg.CA.PermittedDNS
	if len(permitted) == 0 && s.cfg.CA.NameConstraints {
		seen := map[string]bool{}
		for _, pc := range s.cfg.Profiles {
			for _, in := range pc.Inject {
				if in.Scheme == "https" && !seen[in.Host] {
					seen[in.Host] = true
					permitted = append(permitted, in.Host)
				}
			}
		}
	}
	ca, err := LoadOrCreateCA(s.cfg.CA.Dir, permitted)
	if err != nil {
		return nil, err
	}
	s.ca = ca

	s.running = map[string]*runningProfile{}
	s.addrs = map[string]string{}
	if err := s.apply(s.cfg); err != nil {
		s.Close()
		return nil, err
	}
	return s.copyAddrs(), nil
}

func (s *Server) copyAddrs() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.addrs))
	for k, v := range s.addrs {
		out[k] = v
	}
	return out
}

// Reload applies a new configuration without a restart: profiles that were added are started, removed
// ones are stopped and changed ones are restarted. Unchanged profiles keep their listeners and connections.
// CA settings and extra root CAs are only read at start-up (restart to change them).
func (s *Server) Reload(cfg *Config) (map[string]string, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	up, err := newUpstreamSel(cfg.Upstream)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.cfg = cfg
	s.upstream = up
	s.mu.Unlock()
	err = s.apply(cfg)
	return s.copyAddrs(), err
}

func profileHash(pc ProfileConfig, cfg *Config) string {
	b, _ := json.Marshal(struct {
		P ProfileConfig
		C []ChainConfig
		U *UpstreamConfig
	}{pc, cfg.Chain, cfg.Upstream})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// apply makes the running profiles match cfg.Profiles.
func (s *Server) apply(cfg *Config) error {
	want := map[string]ProfileConfig{}
	for _, pc := range cfg.Profiles {
		want[pc.Name] = pc
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, rp := range s.running {
		if _, ok := want[name]; !ok {
			s.log.Info("profile removed", "profile", name)
			rp.close()
			delete(s.running, name)
			s.dropAddrs(name)
		}
	}
	var firstErr error
	for _, pc := range cfg.Profiles {
		h := profileHash(pc, cfg)
		if rp, ok := s.running[pc.Name]; ok {
			if rp.hash == h {
				continue
			}
			s.log.Info("profile changed, restarting it", "profile", pc.Name)
			rp.close()
			delete(s.running, pc.Name)
			s.dropAddrs(pc.Name)
		}
		rp, err := s.startProfile(pc, h)
		if err != nil {
			s.log.Error("profile failed to start", "profile", pc.Name, "err", err.Error())
			if firstErr == nil {
				firstErr = fmt.Errorf("profile %q: %w", pc.Name, err)
			}
			continue
		}
		s.running[pc.Name] = rp
	}
	return firstErr
}

func (s *Server) dropAddrs(name string) {
	for k := range s.addrs {
		if k == name || strings.HasPrefix(k, name+".") {
			delete(s.addrs, k)
		}
	}
}

func (s *Server) startProfile(pc ProfileConfig, hash string) (*runningProfile, error) {
	p, err := s.newProfile(pc)
	if err != nil {
		return nil, err
	}
	rp := &runningProfile{p: p, hash: hash}
	ln, err := net.Listen("tcp", pc.Listen)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second,
		ErrorLog: slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)}
	rp.servers = append(rp.servers, srv)
	s.addrs[pc.Name] = ln.Addr().String()
	go srv.Serve(ln)
	if err := s.startTransparent(rp, p, pc, s.addrs); err != nil {
		rp.close()
		s.dropAddrs(pc.Name)
		return nil, err
	}
	s.log.Info("profile started", "profile", pc.Name, "listen", ln.Addr().String())
	return rp, nil
}

// loadRoots builds the roots used to verify upstream certificates. It adds the configured extra CAs to the system roots (verification is never disabled).
// If a test injected UpstreamRoots, only those are used.
func (s *Server) loadRoots() (*x509.CertPool, error) {
	if s.UpstreamRoots != nil {
		return s.UpstreamRoots, nil
	}
	if len(s.cfg.UpstreamCAFiles) == 0 {
		return nil, nil // system roots
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, f := range s.cfg.UpstreamCAFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New("upstream_ca_files: cannot read PEM: " + f)
		}
	}
	return pool, nil
}

func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, rp := range s.running {
		rp.close()
		delete(s.running, name)
	}
}

// startTransparent starts the transparent mode listeners (TLS/HTTP/DNS). Addresses are returned in addrs under keys such as "<profile>.tls".
func (s *Server) startTransparent(rp *runningProfile, p *profile, pc ProfileConfig, addrs map[string]string) error {
	t := pc.Transparent
	if t == nil {
		return nil
	}
	if t.TLSListen != "" {
		ln, err := net.Listen("tcp", t.TLSListen)
		if err != nil {
			return err
		}
		rp.closers = append(rp.closers, ln)
		addrs[pc.Name+".tls"] = ln.Addr().String()
		go p.serveTransparentTLS(ln)
	}
	if t.HTTPListen != "" {
		ln, err := net.Listen("tcp", t.HTTPListen)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: p.transparentHTTPHandler(), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second,
			ErrorLog: slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)}
		rp.servers = append(rp.servers, srv)
		addrs[pc.Name+".http"] = ln.Addr().String()
		go srv.Serve(ln)
	}
	if t.DNSListen != "" {
		ans := netip.MustParseAddr("198.18.0.1")
		if t.AnswerIP != "" {
			ans = netip.MustParseAddr(t.AnswerIP)
		}
		pcn, err := net.ListenPacket("udp", t.DNSListen)
		if err != nil {
			return err
		}
		rp.closers = append(rp.closers, pcn)
		addrs[pc.Name+".dns"] = pcn.LocalAddr().String()
		go p.serveDNSUDP(pcn, ans)
		// TCP listens on the same address as UDP (in tests with port 0, it uses the port chosen for UDP)
		ln, err := net.Listen("tcp", pcn.LocalAddr().String())
		if err != nil {
			return err
		}
		rp.closers = append(rp.closers, ln)
		go p.serveDNSTCP(ln, ans)
	}
	return nil
}

func (s *Server) newProfile(pc ProfileConfig) (*profile, error) {
	p := &profile{s: s, name: pc.Name, log: s.log.With("profile", pc.Name), allow: newAllowRules(pc.Allow)}
	own, err := buildChain(pc.Chain)
	if err != nil {
		return nil, err
	}
	global, err := buildChain(s.cfg.Chain)
	if err != nil {
		return nil, err
	}
	p.chain = append(own, global...) // profile rules first, global rules after
	p.up = s.upstream
	if pc.Upstream != nil {
		if p.up, err = newUpstreamSel(pc.Upstream); err != nil {
			return nil, err
		}
	}
	p.plainTr = &http.Transport{
		Proxy:           func(req *http.Request) (*url.URL, error) { return p.upstreamFor(req.URL.Hostname()) }, // do not consult environment variables
		TLSClientConfig: &tls.Config{RootCAs: s.roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if p.isChainAddr(addr) { // the upstream proxy itself is trusted by configuration (loopback is allowed)
				return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, network, addr)
			}
			host, ps, _ := net.SplitHostPort(addr)
			port, _ := strconv.Atoi(ps)
			priv, _ := ctx.Value(privateKey{}).(bool)
			return s.dial.dialDirect(ctx, host, port, priv)
		},
		TLSHandshakeTimeout: 15 * time.Second, IdleConnTimeout: 90 * time.Second, MaxIdleConnsPerHost: 4,
	}
	p.plainRP = &httputil.ReverseProxy{
		Transport:     p.plainTr,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.Header.Del("Proxy-Connection")
			pr.Out.Header.Del("Proxy-Authorization")
			if tok, _ := pr.In.Context().Value(tokenKey{}).(string); tok != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+tok)
			}
			priv, _ := pr.In.Context().Value(privateKey{}).(bool)
			pr.Out = pr.Out.WithContext(context.WithValue(pr.Out.Context(), privateKey{}, priv))
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			p.log.Warn("plain upstream error", "host", r.URL.Host, "err", err.Error())
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
	for _, in := range pc.Inject {
		port := in.Port
		if port == 0 {
			port = map[string]int{"https": 443, "http": 80}[in.Scheme]
		}
		tok, err := s.tokens.get(in.Token.Kind, in.Token.Path)
		if err != nil {
			return nil, err
		}
		r := &injectRule{host: normHost(in.Host), port: port, scheme: in.Scheme, dummy: in.DummyFile, tok: tok, paths: in.Paths, ownAuth: in.OwnAuthPaths, private: in.Private}
		if in.Scheme == "https" {
			r.handler = p.interceptHandler(r)
		}
		p.inject = append(p.inject, r)
	}
	return p, nil
}

// upstreamFor returns the upstream proxy to use for connections to host. Priority: per-host chain > profile/global upstream > direct (nil).
func (p *profile) upstreamFor(host string) (*url.URL, error) {
	if u, matched, err := chainFor(p.chain, host); matched || err != nil {
		return u, err
	}
	return p.up.For(host)
}

// isChainAddr reports whether the connection is to an upstream proxy itself (trusted by configuration, so restrictions such as the loopback ban do not apply).
func (p *profile) isChainAddr(addr string) bool {
	for _, c := range p.chain {
		if c.up != nil && c.up.u.Host == addr {
			return true
		}
	}
	return p.up.addr() == addr
}

func (p *profile) findInject(scheme, host string, port int) *injectRule {
	host = normHost(host)
	for _, r := range p.inject {
		if r.scheme == scheme && r.host == host && r.port == port {
			return r
		}
	}
	return nil
}

func (p *profile) dialTarget(ctx context.Context, host string, port int, private bool) (net.Conn, error) {
	u, err := p.upstreamFor(host)
	if err != nil {
		return nil, err
	}
	if u != nil {
		return p.s.dial.dialUpstream(ctx, u, host, port)
	}
	return p.s.dial.dialDirect(ctx, host, port, private)
}

func (p *profile) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		p.handleConnect(w, r)
	case r.URL.IsAbs():
		p.handlePlain(w, r)
	default:
		http.Error(w, "proxy requests only", http.StatusBadRequest)
	}
}

func splitHostPort(hp string) (string, int, bool) {
	h, ps, err := net.SplitHostPort(hp)
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}
	return normHost(h), port, true
}

func (p *profile) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, ok := splitHostPort(r.Host)
	if !ok {
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	if rule := p.findInject("https", host, port); rule != nil {
		p.log.Info("connect", "host", host, "port", port, "action", "intercept")
		p.intercept(w, rule)
		return
	}
	rl, ok := allowed(p.allow, host, port)
	if !ok {
		p.log.Info("connect", "host", host, "port", port, "action", "deny")
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	up, err := p.dialTarget(r.Context(), host, port, rl.private)
	if err != nil {
		p.log.Warn("connect dial", "host", host, "port", port, "err", err.Error())
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	conn, err := hijackConn(w)
	if err != nil {
		up.Close()
		return
	}
	p.log.Info("connect", "host", host, "port", port, "action", "tunnel")
	tunnel(conn, up)
}

// hijackConn hijacks the connection and returns 200. Bytes that were read ahead are not lost.
func hijackConn(w http.ResponseWriter) (net.Conn, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("hijack unsupported")
	}
	c, brw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		c.Close()
		return nil, err
	}
	if n := brw.Reader.Buffered(); n > 0 {
		b, _ := brw.Reader.Peek(n)
		return &prefixConn{Conn: c, r: io.MultiReader(bytesReader(b), c)}, nil
	}
	return c, nil
}

func (p *profile) intercept(w http.ResponseWriter, rule *injectRule) {
	conn, err := hijackConn(w)
	if err != nil {
		return
	}
	p.interceptConn(conn, rule)
}

// interceptConn terminates TLS with the client (presenting a certificate for the host subject to injection) and relays the decrypted requests.
func (p *profile) interceptConn(conn net.Conn, rule *injectRule) {
	tc := tls.Server(conn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if chi.ServerName != "" && normHost(chi.ServerName) != rule.host {
				return nil, errors.New("sni mismatch")
			}
			return p.s.ca.CertFor(rule.host)
		},
	})
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tc.Handshake(); err != nil {
		p.log.Warn("intercept handshake", "host", rule.host, "err", err.Error())
		conn.Close()
		return
	}
	conn.SetDeadline(time.Time{})
	srv := &http.Server{Handler: rule.handler, ReadHeaderTimeout: 30 * time.Second,
		ErrorLog: slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)}
	srv.Serve(newOnceListener(tc))
}

// authorize checks the path, Host and dummy token against the injection rule and returns the real token to inject.
// Requests without an auth header are passed without a token, only for allowed paths.
func (p *profile) authorize(w http.ResponseWriter, r *http.Request, rule *injectRule) (string, bool) {
	path, ok := normalizePath(r.URL.EscapedPath())
	if !ok {
		p.log.Info("inject", "host", rule.host, "action", "deny-ambiguous-path")
		http.Error(w, "bad path", http.StatusBadRequest)
		return "", false
	}
	if !pathAllowed(rule.paths, path) {
		p.log.Info("inject", "host", rule.host, "path", path, "action", "deny-path")
		http.Error(w, "path not allowed", http.StatusNotFound)
		return "", false
	}
	if rule.scheme == "https" {
		h := r.Host
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
		if normHost(h) != rule.host {
			p.log.Info("inject", "host", rule.host, "action", "deny-host-header")
			http.Error(w, "host mismatch", http.StatusForbidden)
			return "", false
		}
	}
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return "", true
	}
	d, err := os.ReadFile(rule.dummy)
	if err != nil {
		http.Error(w, "dummy unavailable", http.StatusServiceUnavailable)
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(auth), []byte("Bearer "+strings.TrimSpace(string(d)))) != 1 {
		if pathAllowed(rule.ownAuth, path) {
			return "", true // a credential the service issued to the client itself: nothing of ours to swap
		}
		p.log.Info("inject", "host", rule.host, "path", path, "action", "deny-dummy", "auth", h8(auth))
		http.Error(w, "forbidden", http.StatusForbidden)
		return "", false
	}
	tok, err := rule.tok.Token()
	if err != nil {
		p.log.Warn("inject", "host", rule.host, "action", "token-unavailable", "err", err.Error())
		http.Error(w, "upstream credential unavailable (host-side refresh failed; re-login required)", http.StatusServiceUnavailable)
		return "", false
	}
	p.log.Debug("inject", "host", rule.host, "path", path, "action", "swap")
	return tok, true
}

// interceptHandler relays decrypted https requests to the fixed upstream (rule.host:rule.port).
func (p *profile) interceptHandler(rule *injectRule) http.Handler {
	s := p.s
	tr := &http.Transport{
		Proxy: nil, // do not pick up HTTP_PROXY from the environment
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if s.TestDial != nil {
				return s.TestDial(ctx, rule.host, rule.port)
			}
			return p.dialTarget(ctx, rule.host, rule.port, rule.private)
		},
		TLSClientConfig:     &tls.Config{ServerName: rule.host, RootCAs: s.roots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 15 * time.Second, IdleConnTimeout: 90 * time.Second, MaxIdleConnsPerHost: 4,
	}
	upstream := rule.host
	if rule.port != 443 {
		upstream = net.JoinHostPort(rule.host, strconv.Itoa(rule.port))
	}
	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1, // flush SSE immediately
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = upstream
			pr.Out.Host = upstream // the upstream host is determined from the rule's constants, not from the request
			if tok, _ := pr.In.Context().Value(tokenKey{}).(string); tok != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+tok)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			p.log.Warn("upstream error", "host", rule.host, "err", err.Error())
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := p.authorize(w, r, rule)
		if !ok {
			return
		}
		rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tokenKey{}, tok)))
	})
}

func (p *profile) handlePlain(w http.ResponseWriter, r *http.Request) {
	if r.URL.Scheme != "http" {
		http.Error(w, "http only", http.StatusBadRequest)
		return
	}
	host := normHost(r.URL.Hostname())
	port := 80
	if ps := r.URL.Port(); ps != "" {
		var err error
		if port, err = strconv.Atoi(ps); err != nil {
			http.Error(w, "bad port", http.StatusBadRequest)
			return
		}
	}
	ctx := r.Context()
	if rule := p.findInject("http", host, port); rule != nil {
		tok, ok := p.authorize(w, r, rule)
		if !ok {
			return
		}
		ctx = context.WithValue(context.WithValue(ctx, tokenKey{}, tok), privateKey{}, rule.private)
	} else if rl, ok := allowed(p.allow, host, port); ok {
		ctx = context.WithValue(ctx, privateKey{}, rl.private)
	} else {
		p.log.Info("plain", "host", host, "port", port, "action", "deny")
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	p.plainRP.ServeHTTP(w, r.WithContext(ctx))
}

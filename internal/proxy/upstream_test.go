package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeProxy stands in for an upstream proxy. It accepts CONNECT (HTTP) or SOCKS5, records the request, and relays to backend.
type fakeProxy struct {
	addr    string
	mu      sync.Mutex
	targets []string
	auths   []string
	atyps   []byte
	plain   []string // URLs received over plain HTTP (absolute URI)
}

func (f *fakeProxy) targetList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.targets...)
}
func (f *fakeProxy) rec(target, auth string) {
	f.mu.Lock()
	f.targets = append(f.targets, target)
	f.auths = append(f.auths, auth)
	f.mu.Unlock()
}

// newHTTPProxy accepts CONNECT and plain forwarding. If want is non-empty, it requires Basic auth (user:pass).
func newHTTPProxy(t *testing.T, want string, backend func(target string) string) *fakeProxy {
	f := &fakeProxy{}
	check := func(r *http.Request) (string, bool) {
		got := r.Header.Get("Proxy-Authorization")
		if want == "" {
			return got, true
		}
		return got, got == "Basic "+base64.StdEncoding.EncodeToString([]byte(want))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := check(r)
		if !ok {
			w.Header().Set("Proxy-Authenticate", `Basic realm="corp"`)
			http.Error(w, "auth required", http.StatusProxyAuthRequired)
			return
		}
		if r.Method == http.MethodConnect {
			dst := backend(r.Host)
			up, err := net.Dial("tcp", dst)
			if dst == "" || err != nil {
				http.Error(w, "x", 502)
				return
			}
			f.rec(r.Host, auth)
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
			tunnel(c, up)
			return
		}
		f.rec(r.URL.Host, auth)
		f.mu.Lock()
		f.plain = append(f.plain, r.URL.String())
		f.mu.Unlock()
		req, _ := http.NewRequest(r.Method, "http://"+backend(r.URL.Host)+r.URL.RequestURI(), r.Body)
		req.Header = r.Header.Clone()
		req.Header.Del("Proxy-Authorization")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, "x", 502)
			return
		}
		defer res.Body.Close()
		w.WriteHeader(res.StatusCode)
		io.Copy(w, res.Body)
	}))
	t.Cleanup(srv.Close)
	f.addr = srv.Listener.Addr().String()
	return f
}

// newSOCKS5Proxy speaks SOCKS5. If want is non-empty, it requires user:pass auth (RFC 1929).
func newSOCKS5Proxy(t *testing.T, want string, backend func(target string) string) *fakeProxy {
	f := &fakeProxy{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var h [2]byte
				if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 5 {
					return
				}
				io.CopyN(io.Discard, c, int64(h[1]))
				auth := ""
				if want != "" {
					c.Write([]byte{5, 2})
					var v [2]byte
					io.ReadFull(c, v[:])
					u := make([]byte, v[1])
					io.ReadFull(c, u)
					var pl [1]byte
					io.ReadFull(c, pl[:])
					p := make([]byte, pl[0])
					io.ReadFull(c, p)
					auth = string(u) + ":" + string(p)
					if auth != want {
						c.Write([]byte{1, 1})
						return
					}
					c.Write([]byte{1, 0})
				} else {
					c.Write([]byte{5, 0})
				}
				var r [4]byte
				io.ReadFull(c, r[:])
				var host string
				switch r[3] {
				case 3:
					var l [1]byte
					io.ReadFull(c, l[:])
					b := make([]byte, l[0])
					io.ReadFull(c, b)
					host = string(b)
				default:
					c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				var pb [2]byte
				io.ReadFull(c, pb[:])
				target := fmt.Sprintf("%s:%d", host, int(pb[0])<<8|int(pb[1]))
				dst := backend(target)
				up, err := net.Dial("tcp", dst)
				if dst == "" || err != nil {
					c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				f.rec(target, auth)
				f.mu.Lock()
				f.atyps = append(f.atyps, r[3])
				f.mu.Unlock()
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				tunnel(c, up)
			}()
		}
	}()
	return f
}

func authFile(t *testing.T, userpass string) string {
	return writeFile(t, t.TempDir(), "proxyauth", userpass+"\n")
}

func TestUpstreamHTTPProxy_InterceptTunnelAndAuth(t *testing.T) {
	echo := echoServer(t)
	var fp *fakeProxy
	var logBuf bytes.Buffer
	e := newLLMEnv(t, okHandler(), "bearer-file", "", func(s *Server, up *httptest.Server) {
		fp = newHTTPProxy(t, "alice:s3cret-pw", func(target string) string {
			if target == "api.test:443" {
				return up.Listener.Addr().String()
			}
			return echo.Addr().String()
		})
		s.TestDial = nil // do not connect directly; go through the upstream proxy
		s.cfg.Upstream = &UpstreamConfig{Proxy: "http://" + fp.addr, AuthFile: authFile(t, "alice:s3cret-pw")}
		s.cfg.Profiles[0].Allow = []AllowConfig{{Host: `^plain\.test$`, Ports: []int{443}}}
		s.log = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	if res, _ := e.do(t, "POST", "/v1/messages", "Bearer "+dummyTok); res.StatusCode != 200 {
		t.Fatalf("decrypted host did not pass through the upstream proxy: %d", res.StatusCode)
	}
	if h, _ := e.seen.last(); h.Get("Authorization") != "Bearer "+realTok {
		t.Fatalf("upstream Authorization = %q", h.Get("Authorization"))
	}
	code, c, br := rawConnect(t, e.addr, "plain.test:443")
	if code != 200 {
		t.Fatalf("passthrough did not pass through the upstream proxy: %d", code)
	}
	c.Write([]byte("hi"))
	buf := make([]byte, 2)
	io.ReadFull(br, buf)
	if string(buf) != "hi" {
		t.Fatalf("echo: %q", buf)
	}
	got := fp.targetList()
	if len(got) != 2 || got[0] != "api.test:443" || got[1] != "plain.test:443" {
		t.Fatalf("destination received by upstream proxy: %v", got)
	}
	for _, a := range fp.auths {
		if a != "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:s3cret-pw")) {
			t.Fatalf("proxy auth was not passed: %q", a)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if strings.Contains(logBuf.String(), "s3cret-pw") || strings.Contains(logBuf.String(), base64.StdEncoding.EncodeToString([]byte("alice:s3cret-pw"))) {
		t.Fatal("the proxy password appears in the log")
	}
}

func TestUpstreamHTTPProxy_WrongCredentialsFail(t *testing.T) {
	echo := echoServer(t)
	fp := newHTTPProxy(t, "alice:right", func(string) string { return echo.Addr().String() })
	_, addr := startProxy(t, ProfileConfig{Allow: []AllowConfig{{Host: `^plain\.test$`, Ports: []int{443}}}}, false, func(s *Server) {
		s.cfg.Upstream = &UpstreamConfig{Proxy: "http://alice:wrong@" + fp.addr}
	})
	if code, _, _ := rawConnect(t, addr, "plain.test:443"); code != 502 {
		t.Fatalf("passed even though authentication failed: %d", code)
	}
	if len(fp.targetList()) != 0 {
		t.Fatal("a connection that failed authentication was relayed")
	}
}

func TestUpstreamAuthFileMissingFailsClosed(t *testing.T) {
	echo := echoServer(t)
	fp := newHTTPProxy(t, "", func(string) string { return echo.Addr().String() })
	_, addr := startProxy(t, ProfileConfig{Allow: []AllowConfig{{Host: `^plain\.test$`, Ports: []int{443}}}}, false, func(s *Server) {
		s.cfg.Upstream = &UpstreamConfig{Proxy: "http://" + fp.addr, AuthFile: "/nonexistent/auth"}
	})
	if code, _, _ := rawConnect(t, addr, "plain.test:443"); code != 502 {
		t.Fatalf("passed directly/unauthenticated although the auth file is missing: %d", code)
	}
	if len(fp.targetList()) != 0 {
		t.Fatal("connected to the upstream proxy without authentication")
	}
}

func TestUpstreamSOCKS5_AuthAndRemoteDNS(t *testing.T) {
	echo := echoServer(t)
	var fp *fakeProxy
	e := newLLMEnv(t, okHandler(), "bearer-file", "", func(s *Server, up *httptest.Server) {
		fp = newSOCKS5Proxy(t, "bob:pw", func(target string) string {
			if target == "api.test:443" {
				return up.Listener.Addr().String()
			}
			return echo.Addr().String()
		})
		s.TestDial = nil
		s.cfg.Upstream = &UpstreamConfig{Proxy: "socks5://" + fp.addr, AuthFile: authFile(t, "bob:pw")}
		s.cfg.Profiles[0].Allow = []AllowConfig{{Host: `^plain\.test$`, Ports: []int{443}}}
	})
	if res, _ := e.do(t, "POST", "/v1/messages", "Bearer "+dummyTok); res.StatusCode != 200 {
		t.Fatalf("decrypted host did not pass through SOCKS5: %d", res.StatusCode)
	}
	if code, _, _ := rawConnect(t, e.addr, "plain.test:443"); code != 200 {
		t.Fatalf("passthrough via SOCKS5: %d", code)
	}
	fp.mu.Lock()
	defer fp.mu.Unlock()
	if len(fp.targets) != 2 {
		t.Fatalf("destinations: %v", fp.targets)
	}
	for i, a := range fp.atyps {
		if a != 3 {
			t.Errorf("#%d: destination was not passed as a domain name (ATYP=%d); it is being resolved locally", i, a)
		}
	}
	for _, a := range fp.auths {
		if a != "bob:pw" {
			t.Errorf("SOCKS5 auth = %q", a)
		}
	}
}

func TestUpstreamNoProxyAndDirectOverride(t *testing.T) {
	echo := echoServer(t)
	fp := newHTTPProxy(t, "", func(string) string { return echo.Addr().String() })
	allow := []AllowConfig{{Host: `^127\.0\.0\.1$`, Ports: []int{portOf(echo)}}, {Host: `^viaproxy\.test$`, Ports: []int{443}}}
	t.Run("hosts matching no_proxy connect directly", func(t *testing.T) {
		_, addr := startProxy(t, ProfileConfig{Allow: allow}, false, func(s *Server) {
			s.cfg.Upstream = &UpstreamConfig{Proxy: "http://" + fp.addr, NoProxy: []string{`^127\.0\.0\.1$`}}
		})
		if code, _, _ := rawConnect(t, addr, fmt.Sprintf("127.0.0.1:%d", portOf(echo))); code != 200 {
			t.Fatal(code)
		}
		if n := len(fp.targetList()); n != 0 {
			t.Fatalf("a no_proxy host went through the upstream proxy (%d)", n)
		}
		if code, _, _ := rawConnect(t, addr, "viaproxy.test:443"); code != 200 {
			t.Fatal(code)
		}
		if got := fp.targetList(); len(got) != 1 || got[0] != "viaproxy.test:443" {
			t.Fatalf("destination received by upstream proxy: %v", got)
		}
	})
	t.Run("a profile's direct disables the global setting", func(t *testing.T) {
		before := len(fp.targetList())
		_, addr := startProxy(t, ProfileConfig{Allow: allow, Upstream: &UpstreamConfig{Proxy: "direct"}}, false, func(s *Server) {
			s.cfg.Upstream = &UpstreamConfig{Proxy: "http://" + fp.addr}
		})
		if code, _, _ := rawConnect(t, addr, fmt.Sprintf("127.0.0.1:%d", portOf(echo))); code != 200 {
			t.Fatal(code)
		}
		if len(fp.targetList()) != before {
			t.Fatal("a direct profile went through the upstream proxy")
		}
	})
}

func TestChainRuleBeatsGlobalUpstream(t *testing.T) {
	echo := echoServer(t)
	global := newHTTPProxy(t, "", func(string) string { return echo.Addr().String() })
	chain := newHTTPProxy(t, "", func(string) string { return echo.Addr().String() })
	pc := ProfileConfig{
		Allow: []AllowConfig{{Host: `^a\.test$`, Ports: []int{443}}, {Host: `^b\.test$`, Ports: []int{443}}},
		Chain: []ChainConfig{{Host: `^a\.test$`, Proxy: "http://" + chain.addr}},
	}
	_, addr := startProxy(t, pc, false, func(s *Server) { s.cfg.Upstream = &UpstreamConfig{Proxy: "http://" + global.addr} })
	rawConnect(t, addr, "a.test:443")
	rawConnect(t, addr, "b.test:443")
	if g, c := global.targetList(), chain.targetList(); len(c) != 1 || c[0] != "a.test:443" || len(g) != 1 || g[0] != "b.test:443" {
		t.Fatalf("wrong priority: chain=%v global=%v", c, g)
	}
}

func TestPlainHTTPViaUpstream(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "plain-ok") }))
	defer backend.Close()
	fp := newHTTPProxy(t, "u:p", func(string) string { return backend.Listener.Addr().String() })
	_, addr := startProxy(t, ProfileConfig{Allow: []AllowConfig{{Host: `^plain\.test$`, Ports: []int{80}}}}, false, func(s *Server) {
		s.cfg.Upstream = &UpstreamConfig{Proxy: "http://u:p@" + fp.addr}
	})
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	fmt.Fprint(c, "GET http://plain.test/x HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n")
	b, _ := io.ReadAll(c)
	if !strings.Contains(string(b), "plain-ok") {
		t.Fatalf("plain HTTP did not pass through the upstream proxy: %q", b)
	}
	if got := fp.targetList(); len(got) != 1 || got[0] != "plain.test" {
		t.Fatalf("received by upstream: %v", got)
	}
}

func TestRefreshUsesUpstreamProxy(t *testing.T) {
	f := newOAuthFake(t, false)
	fp := newHTTPProxy(t, "u:p", func(target string) string { return f.srv.Listener.Addr().String() })
	creds := credsFile(t, t.TempDir(), time.Minute)
	e := newLLMEnv(t, okHandler(), "claude-oauth", creds, func(s *Server, up *httptest.Server) {
		s.OAuth = OAuthEndpoint{URL: "http://oauth.test/token", ClientID: "c", Scope: "s"}
		s.cfg.Upstream = &UpstreamConfig{Proxy: "http://u:p@" + fp.addr, NoProxy: []string{`^api\.test$`}} // the LLM itself is direct; the auth server goes through the proxy
	})
	if res, _ := e.do(t, "POST", "/v1/messages", "Bearer "+dummyTok); res.StatusCode != 200 {
		t.Fatalf("status=%d", res.StatusCode)
	}
	if got := fp.targetList(); len(got) != 1 || got[0] != "oauth.test" {
		t.Fatalf("refresh did not go through the upstream proxy: %v", got)
	}
	if h, _ := e.seen.last(); h.Get("Authorization") != "Bearer NEW1" {
		t.Fatalf("token after refresh: %q", h.Get("Authorization"))
	}
	_ = json.Marshal
}

func TestUpstreamConfigValidation(t *testing.T) {
	bad := []*UpstreamConfig{{Proxy: "ftp://x:1"}, {Proxy: "http://nohost"}, {Proxy: "http://x:1", NoProxy: []string{"("}}}
	for _, u := range bad {
		cfg := &Config{CA: CAConfig{Dir: "x"}, Upstream: u, Profiles: []ProfileConfig{{Name: "a", Listen: "127.0.0.1:1"}}}
		if cfg.Validate() == nil {
			t.Errorf("accepted an invalid configuration: %+v", u)
		}
	}
	ok := &Config{CA: CAConfig{Dir: "x"}, Upstream: &UpstreamConfig{Proxy: "socks5h://u:p@proxy.corp:1080"}, Profiles: []ProfileConfig{{Name: "a", Listen: "127.0.0.1:1"}}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
}

// A different upstream proxy per host name (a mix of HTTP and SOCKS5), per-rule authentication, and explicit direct.
func TestPerHostUpstreamsMixedKindsAuthAndDirect(t *testing.T) {
	echo := echoServer(t)
	toEcho := func(string) string { return echo.Addr().String() }
	dedicated := newHTTPProxy(t, "svc:pw1", toEcho) // dedicated chain for one host (HTTP proxy with auth)
	corp := newSOCKS5Proxy(t, "corp:pw2", toEcho)   // corporate default (with SOCKS5 auth)
	other := newHTTPProxy(t, "", toEcho)            // a different one for specific hosts only
	pc := ProfileConfig{
		Allow: []AllowConfig{{Host: `^(dedicated|plain|special|local)\.test$`, Ports: []int{443}}},
		Chain: []ChainConfig{{Host: `^special\.test$`, Proxy: "http://" + other.addr}}, // profile side first
	}
	_, addr := startProxy(t, pc, false, func(s *Server) {
		s.cfg.Chain = []ChainConfig{
			{Host: `^dedicated\.test$`, Proxy: "http://" + dedicated.addr, AuthFile: authFile(t, "svc:pw1")},
			{Host: `^local\.test$`, Proxy: "direct"}, // connect directly without the global upstream (= here loopback is forbidden, so 502 is the correct result)
		}
		s.cfg.Upstream = &UpstreamConfig{Proxy: "socks5://" + corp.addr, AuthFile: authFile(t, "corp:pw2")}
		s.AllowLoopback = false
	})
	for _, host := range []string{"dedicated.test", "plain.test", "special.test"} {
		if code, _, _ := rawConnect(t, addr, host+":443"); code != 200 {
			t.Fatalf("%s: %d", host, code)
		}
	}
	// local.test is direct -> cannot be resolved, 502 (no upstream is used)
	if code, _, _ := rawConnect(t, addr, "local.test:443"); code != 502 {
		t.Fatalf("the direct setting has no effect: %d", code)
	}
	if got := dedicated.targetList(); len(got) != 1 || got[0] != "dedicated.test:443" {
		t.Errorf("upstream for the dedicated chain: %v", got)
	}
	if got := corp.targetList(); len(got) != 1 || got[0] != "plain.test:443" {
		t.Errorf("default upstream (SOCKS5): %v", got)
	}
	if got := other.targetList(); len(got) != 1 || got[0] != "special.test:443" {
		t.Errorf("upstream for the profile's chain: %v", got)
	}
	if dedicated.auths[0] != "Basic "+base64.StdEncoding.EncodeToString([]byte("svc:pw1")) {
		t.Errorf("credentials for the dedicated chain were not passed")
	}
	if corp.auths[0] != "corp:pw2" {
		t.Errorf("credentials for the default upstream were not passed: %q", corp.auths[0])
	}
}

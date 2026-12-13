package proxy

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type seen struct {
	mu    sync.Mutex
	hdrs  []http.Header
	hosts []string
}

func (s *seen) record(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hdrs = append(s.hdrs, r.Header.Clone())
	s.hosts = append(s.hosts, r.Host)
}
func (s *seen) last() (http.Header, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hdrs) == 0 {
		return nil, ""
	}
	return s.hdrs[len(s.hdrs)-1], s.hosts[len(s.hosts)-1]
}
func (s *seen) count() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.hdrs) }

// llmEnv is a proxy with one injection rule for api.test, together with its upstream.
type llmEnv struct {
	s    *Server
	addr string
	up   *httptest.Server
	seen *seen
	dir  string
	cl   *http.Client
}

func newLLMEnv(t *testing.T, h http.Handler, tokenKind, tokenPath string, mod func(*Server, *httptest.Server)) *llmEnv {
	t.Helper()
	dir := t.TempDir()
	sn := &seen{}
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sn.record(r); h.ServeHTTP(w, r) })
	up, pool := upstreamServer(t, "api.test", wrapped)
	dummy := writeFile(t, dir, "dummy", dummyTok)
	if tokenPath == "" {
		tokenPath = writeFile(t, dir, "real", realTok)
	}
	pc := ProfileConfig{Inject: []InjectConfig{{
		Host: "api.test", Scheme: "https", DummyFile: dummy, Token: TokenConfig{Kind: tokenKind, Path: tokenPath},
		Paths: []string{"/v1/messages", "/api/*", "/ws"}, OwnAuthPaths: []string{"/api/own/*"},
	}}}
	s, addr := startProxy(t, pc, false, func(s *Server) {
		s.UpstreamRoots = pool
		s.TestDial = func(ctx context.Context, host string, port int) (net.Conn, error) {
			return net.Dial("tcp", up.Listener.Addr().String())
		}
		if mod != nil {
			mod(s, up)
		}
	})
	return &llmEnv{s: s, addr: addr, up: up, seen: sn, dir: dir, cl: proxyClient(t, s, addr)}
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
}

func (e *llmEnv) do(t *testing.T, method, path, auth string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, "https://api.test"+path, strings.NewReader("{}"))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	req.Header.Set("X-App", "cli")
	res, err := e.cl.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

func TestInjectSwapsDummyForReal(t *testing.T) {
	e := newLLMEnv(t, okHandler(), "bearer-file", "", nil)
	res, body := e.do(t, "POST", "/v1/messages", "Bearer "+dummyTok)
	if res.StatusCode != 200 || body != "ok" {
		t.Fatalf("status=%d body=%q", res.StatusCode, body)
	}
	h, host := e.seen.last()
	if got := h.Get("Authorization"); got != "Bearer "+realTok {
		t.Fatalf("Authorization that reached upstream = %q", got)
	}
	if host != "api.test" {
		t.Fatalf("Host = %q", host)
	}
	if h.Get("X-App") != "cli" {
		t.Fatal("the client's header was lost")
	}
	for _, bad := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "Via"} {
		if h.Get(bad) != "" {
			t.Fatalf("an extra header was added: %s=%s", bad, h.Get(bad))
		}
	}
}

func TestInjectDenials(t *testing.T) {
	e := newLLMEnv(t, okHandler(), "bearer-file", "", nil)
	cases := []struct {
		name, method, path, auth string
		want                     int
	}{
		{"dummy token mismatch", "POST", "/v1/messages", "Bearer wrong", 403},
		{"real token sent directly is rejected", "POST", "/v1/messages", "Bearer " + realTok, 403},
		{"path not allowed", "GET", "/api2/x", "Bearer " + dummyTok, 404},
		{"dot segment", "GET", "/api/../admin", "Bearer " + dummyTok, 400},
		{"%2e%2e", "GET", "/api/%2e%2e/admin", "Bearer " + dummyTok, 400},
		{"%2f", "GET", "/api/a%2fb", "Bearer " + dummyTok, 400},
		{"consecutive slashes", "GET", "/api//x", "Bearer " + dummyTok, 400},
	}
	for _, c := range cases {
		res, _ := e.do(t, c.method, c.path, c.auth)
		if res.StatusCode != c.want {
			t.Errorf("%s: status=%d want=%d", c.name, res.StatusCode, c.want)
		}
	}
	if n := e.seen.count(); n != 0 {
		t.Fatalf("rejected requests reached upstream (%d)", n)
	}
}

func TestOwnAuthPathsPassAForeignCredentialUnchanged(t *testing.T) {
	e := newLLMEnv(t, okHandler(), "bearer-file", "", nil)
	if res, _ := e.do(t, "POST", "/api/own/session", "Bearer issued-to-the-client"); res.StatusCode != 200 {
		t.Fatalf("status=%d", res.StatusCode)
	}
	if h, _ := e.seen.last(); h.Get("Authorization") != "Bearer issued-to-the-client" {
		t.Fatalf("Authorization that reached upstream = %q", h.Get("Authorization"))
	}
	// the dummy is still swapped there, and a foreign credential is still refused everywhere else
	if res, _ := e.do(t, "POST", "/api/own/session", "Bearer "+dummyTok); res.StatusCode != 200 {
		t.Fatalf("dummy: status=%d", res.StatusCode)
	}
	if h, _ := e.seen.last(); h.Get("Authorization") != "Bearer "+realTok {
		t.Fatalf("the dummy was not swapped: %q", h.Get("Authorization"))
	}
	if res, _ := e.do(t, "POST", "/api/other", "Bearer issued-to-the-client"); res.StatusCode != 403 {
		t.Fatalf("outside the own-auth paths: status=%d", res.StatusCode)
	}
}

func TestNoAuthPassesWithoutToken(t *testing.T) {
	e := newLLMEnv(t, okHandler(), "bearer-file", "", nil)
	res, _ := e.do(t, "GET", "/api/directory", "")
	if res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	if h, _ := e.seen.last(); h.Get("Authorization") != "" {
		t.Fatal("a token was attached to an unauthenticated request")
	}
}

func TestHostHeaderMustMatch(t *testing.T) {
	e := newLLMEnv(t, okHandler(), "bearer-file", "", nil)
	req, _ := http.NewRequest("GET", "https://api.test/api/x", nil)
	req.Host = "evil.test"
	req.Header.Set("Authorization", "Bearer "+dummyTok)
	res, err := e.cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 403 || e.seen.count() != 0 {
		t.Fatalf("status=%d upstream=%d", res.StatusCode, e.seen.count())
	}
}

func TestSSEArrivesIncrementally(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		io.WriteString(w, "data: one\n\n")
		fl.Flush()
		time.Sleep(500 * time.Millisecond)
		io.WriteString(w, "data: two\n\n")
		fl.Flush()
	})
	e := newLLMEnv(t, h, "bearer-file", "", nil)
	req, _ := http.NewRequest("GET", "https://api.test/api/stream", nil)
	req.Header.Set("Authorization", "Bearer "+dummyTok)
	start := time.Now()
	res, err := e.cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	br := bufio.NewReader(res.Body)
	l1, _ := br.ReadString('\n')
	t1 := time.Since(start)
	br.ReadString('\n')
	l2, _ := br.ReadString('\n')
	t2 := time.Since(start)
	if !strings.Contains(l1, "one") || !strings.Contains(l2, "two") {
		t.Fatalf("invalid content: %q %q", l1, l2)
	}
	if t1 > 300*time.Millisecond || t2 < 450*time.Millisecond {
		t.Fatalf("not streamed incrementally: first=%v second=%v", t1, t2)
	}
}

func TestWebSocketThroughInterceptWithH2Upstream(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, fmt.Sprintf("proto=%d upgrade=%q", r.ProtoMajor, r.Header.Get("Upgrade")), 400)
			return
		}
		c, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
		io.Copy(c, brw)
	})
	e := newLLMEnv(t, h, "bearer-file", "", nil)
	code, c, _ := rawConnect(t, e.addr, "api.test:443")
	if code != 200 {
		t.Fatal(code)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(e.s.CA().CertPEM)
	tc := tlsClient(c, "api.test", pool)
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(tc, "GET /ws HTTP/1.1\r\nHost: api.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: Bearer %s\r\n\r\n", dummyTok)
	br := bufio.NewReader(tc)
	res, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 101 {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("status=%d body=%s", res.StatusCode, b)
	}
	if h, _ := e.seen.last(); h.Get("Authorization") != "Bearer "+realTok {
		t.Fatalf("Authorization of the upgrade request = %q", h.Get("Authorization"))
	}
	tc.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("no echo returned: %v %q", err, buf)
	}
}

func TestTunnelAllowAndDeny(t *testing.T) {
	ln := echoServer(t)
	pc := ProfileConfig{Allow: []AllowConfig{{Host: `^127\.0\.0\.1$`, Ports: []int{portOf(ln)}}}}
	_, addr := startProxy(t, pc, false, nil)

	code, c, br := rawConnect(t, addr, fmt.Sprintf("127.0.0.1:%d", portOf(ln)))
	if code != 200 {
		t.Fatalf("allowed host did not pass: %d", code)
	}
	c.Write([]byte("hello"))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("passthrough echo: %v %q", err, buf)
	}
	for _, target := range []string{"example.com:443", "127.0.0.1:22", fmt.Sprintf("127.0.0.1:%d", portOf(ln)+1)} {
		if code, _, _ := rawConnect(t, addr, target); code != 403 {
			t.Errorf("%s: %d (expected 403)", target, code)
		}
	}
}

func TestAllowRegexMustBeAnchored(t *testing.T) {
	rules := newAllowRules([]AllowConfig{{Host: `^github\.com$`}})
	for host, want := range map[string]bool{
		"github.com": true, "GitHub.com.": true,
		"github.com.evil.example": false, "evilgithub.com": false, "xgithub.com": false,
	} {
		if _, ok := allowed(rules, host, 443); ok != want {
			t.Errorf("%s: %v", host, ok)
		}
	}
	if _, ok := allowed(rules, "github.com", 22); ok {
		t.Error("port 22 passed")
	}
}

func TestPrivateAndLoopbackBlockedAtConnect(t *testing.T) {
	ln := echoServer(t)
	pc := ProfileConfig{Allow: []AllowConfig{{Host: `^localhost$`, Ports: []int{portOf(ln)}}}}
	_, addr := startProxy(t, pc, false, func(s *Server) { s.AllowLoopback = false }) // production behaviour
	code, _, _ := rawConnect(t, addr, fmt.Sprintf("localhost:%d", portOf(ln)))
	if code != 502 {
		t.Fatalf("was able to connect to a host that resolves to loopback: %d", code)
	}
}

func TestChainConnectOnlyForMatchingHost(t *testing.T) {
	ln := echoServer(t)
	var chainTargets []string
	var mu sync.Mutex
	chain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" {
			http.Error(w, "x", 400)
			return
		}
		mu.Lock()
		chainTargets = append(chainTargets, r.Host)
		mu.Unlock()
		up, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			http.Error(w, "x", 502)
			return
		}
		c, _, _ := w.(http.Hijacker).Hijack()
		c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
		tunnel(c, up)
	}))
	defer chain.Close()
	pc := ProfileConfig{
		Allow: []AllowConfig{{Host: `^chained\.test$`, Ports: []int{443}}, {Host: `^127\.0\.0\.1$`, Ports: []int{portOf(ln)}}},
		Chain: []ChainConfig{{Host: `^chained\.test$`, Proxy: chain.URL}},
	}
	_, addr := startProxy(t, pc, false, nil)
	code, c, br := rawConnect(t, addr, "chained.test:443")
	if code != 200 {
		t.Fatalf("CONNECT via chain: %d", code)
	}
	c.Write([]byte("via"))
	buf := make([]byte, 3)
	io.ReadFull(br, buf)
	if string(buf) != "via" {
		t.Fatalf("echo via chain: %q", buf)
	}
	rawConnect(t, addr, fmt.Sprintf("127.0.0.1:%d", portOf(ln))) // a non-matching host does not go through the chain
	mu.Lock()
	defer mu.Unlock()
	if len(chainTargets) != 1 || chainTargets[0] != "chained.test:443" {
		t.Fatalf("CONNECT received by the chain proxy: %v", chainTargets)
	}
}

// A plain-HTTP host reached through an upstream proxy, with the token injected on the host side.
func TestPlainHTTPInjectAndChain(t *testing.T) {
	dir := t.TempDir()
	var got struct {
		sync.Mutex
		url, auth string
	}
	chain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Lock()
		got.url, got.auth = r.URL.String(), r.Header.Get("Authorization")
		got.Unlock()
		io.WriteString(w, "plain-ok")
	}))
	defer chain.Close()
	pc := ProfileConfig{
		Chain: []ChainConfig{{Host: `^dedicated\.test$`, Proxy: chain.URL}},
		Inject: []InjectConfig{{Host: "dedicated.test", Port: 80, Scheme: "http", DummyFile: writeFile(t, dir, "d", dummyTok),
			Token: TokenConfig{Kind: "bearer-file", Path: writeFile(t, dir, "r", realTok)}, Paths: []string{"/v1/*"}}},
	}
	_, addr := startProxy(t, pc, false, nil)
	do := func(path, auth string) (int, string) {
		c, _ := net.Dial("tcp", addr)
		defer c.Close()
		extra := ""
		if auth != "" {
			extra = "Authorization: " + auth + "\r\n"
		}
		fmt.Fprintf(c, "GET http://dedicated.test%s HTTP/1.1\r\nHost: dedicated.test\r\n%sConnection: close\r\n\r\n", path, extra)
		res, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if code, body := do("/v1/chat", "Bearer "+dummyTok); code != 200 || body != "plain-ok" {
		t.Fatalf("code=%d body=%q", code, body)
	}
	got.Lock()
	if got.auth != "Bearer "+realTok || got.url != "http://dedicated.test/v1/chat" {
		t.Fatalf("received by the chain target: url=%q auth=%q", got.url, got.auth)
	}
	got.Unlock()
	if code, _ := do("/v1/chat", "Bearer wrong"); code != 403 {
		t.Errorf("dummy token mismatch: %d", code)
	}
	if code, _ := do("/admin", "Bearer "+dummyTok); code != 404 {
		t.Errorf("path not allowed: %d", code)
	}
	if code, _ := do("/v1/x", ""); code != 200 {
		t.Errorf("no auth: %d", code)
	}
}

// The real token must only ever travel to the injection host, whatever Host header the client claims.
func TestPlainHTTPInjectPinsHostHeader(t *testing.T) {
	dir := t.TempDir()
	var got struct {
		sync.Mutex
		host, auth string
	}
	chain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Lock()
		got.host, got.auth = r.Host, r.Header.Get("Authorization")
		got.Unlock()
		io.WriteString(w, "ok")
	}))
	defer chain.Close()
	pc := ProfileConfig{
		Chain: []ChainConfig{{Host: `.*`, Proxy: chain.URL}},
		Inject: []InjectConfig{{Host: "dedicated.test", Port: 80, Scheme: "http", DummyFile: writeFile(t, dir, "d", dummyTok),
			Token: TokenConfig{Kind: "bearer-file", Path: writeFile(t, dir, "r", realTok)}, Paths: []string{"/v1/*"}}},
	}
	_, addr := startProxy(t, pc, false, nil)
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	fmt.Fprintf(c, "GET http://dedicated.test/v1/x HTTP/1.1\r\nHost: evil.test\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", dummyTok)
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	got.Lock()
	defer got.Unlock()
	if got.auth != "Bearer "+realTok {
		t.Fatalf("the request did not reach the upstream with the real token (auth=%q, status=%d)", got.auth, res.StatusCode)
	}
	if got.host != "dedicated.test" {
		t.Fatalf("the real token was sent with Host %q", got.host)
	}
}

func TestPlainHTTPDeniedHost(t *testing.T) {
	_, addr := startProxy(t, ProfileConfig{Allow: []AllowConfig{{Host: `^ok\.test$`}}}, false, nil)
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	fmt.Fprint(c, "GET http://denied.test/ HTTP/1.1\r\nHost: denied.test\r\nConnection: close\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || res.StatusCode != 403 {
		t.Fatalf("%v %v", err, res)
	}
}

type oauthFake struct {
	hits atomic.Int32
	fail bool
	srv  *httptest.Server
}

func newOAuthFake(t *testing.T, fail bool) *oauthFake {
	f := &oauthFake{fail: fail}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		if f.fail || in["grant_type"] != "refresh_token" || in["refresh_token"] != "RT0" {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		time.Sleep(100 * time.Millisecond) // so that concurrent requests overlap
		json.NewEncoder(w).Encode(map[string]any{"access_token": "NEW1", "refresh_token": "RT1", "expires_in": 28800, "refresh_token_expires_in": 1000000})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func credsFile(t *testing.T, dir string, expiresIn time.Duration) string {
	b, _ := json.Marshal(map[string]any{"claudeAiOauth": map[string]any{
		"accessToken": "OLD", "refreshToken": "RT0", "expiresAt": time.Now().Add(expiresIn).UnixMilli(), "extra": "keep-me",
	}})
	return writeFile(t, dir, "creds.json", string(b))
}

func TestRefreshOnceUnderConcurrency(t *testing.T) {
	f := newOAuthFake(t, false)
	creds := credsFile(t, t.TempDir(), time.Minute) // expires within 10 minutes -> refresh needed
	e := newLLMEnv(t, okHandler(), "claude-oauth", creds, func(s *Server, _ *httptest.Server) {
		s.OAuth = OAuthEndpoint{URL: f.srv.URL, ClientID: "c", Scope: "s"}
	})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if res, _ := e.do(t, "POST", "/v1/messages", "Bearer "+dummyTok); res.StatusCode != 200 {
				t.Errorf("status=%d", res.StatusCode)
			}
		}()
	}
	wg.Wait()
	if n := f.hits.Load(); n != 1 {
		t.Fatalf("refresh count = %d (expected 1)", n)
	}
	if h, _ := e.seen.last(); h.Get("Authorization") != "Bearer NEW1" {
		t.Fatalf("token that reached upstream: %q", h.Get("Authorization"))
	}
	raw, _ := os.ReadFile(creds)
	var d map[string]map[string]any
	json.Unmarshal(raw, &d)
	o := d["claudeAiOauth"]
	if o["accessToken"] != "NEW1" || o["refreshToken"] != "RT1" || o["extra"] != "keep-me" {
		t.Fatalf("invalid content written back: %v", o)
	}
	if st, _ := os.Stat(creds); st.Mode().Perm() != 0o600 {
		t.Fatalf("permissions = %v", st.Mode().Perm())
	}
}

func TestRefreshFailureBacksOff(t *testing.T) {
	f := newOAuthFake(t, true)
	creds := credsFile(t, t.TempDir(), time.Minute)
	e := newLLMEnv(t, okHandler(), "claude-oauth", creds, func(s *Server, _ *httptest.Server) {
		s.OAuth = OAuthEndpoint{URL: f.srv.URL, ClientID: "c", Scope: "s"}
	})
	for i := 0; i < 5; i++ {
		if res, _ := e.do(t, "POST", "/v1/messages", "Bearer "+dummyTok); res.StatusCode != 503 {
			t.Fatalf("status=%d (expected 503)", res.StatusCode)
		}
	}
	if n := f.hits.Load(); n != 1 {
		t.Fatalf("called the auth server again after the failure: %d times", n)
	}
	if e.seen.count() != 0 {
		t.Fatal("sent upstream even though there is no token")
	}
}

func TestNoRefreshWhenFarFromExpiry(t *testing.T) {
	f := newOAuthFake(t, false)
	creds := credsFile(t, t.TempDir(), 5*time.Hour)
	e := newLLMEnv(t, okHandler(), "claude-oauth", creds, func(s *Server, _ *httptest.Server) {
		s.OAuth = OAuthEndpoint{URL: f.srv.URL, ClientID: "c", Scope: "s"}
	})
	e.do(t, "POST", "/v1/messages", "Bearer "+dummyTok)
	if f.hits.Load() != 0 {
		t.Fatal("unnecessary refresh")
	}
	if h, _ := e.seen.last(); h.Get("Authorization") != "Bearer OLD" {
		t.Fatalf("%q", h.Get("Authorization"))
	}
}

func TestCANameConstraints(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir(), []string{"api.test"})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	verify := func(host string) error {
		c, err := ca.CertFor(host)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: pool})
		return err
	}
	if err := verify("api.test"); err != nil {
		t.Fatalf("verification of the permitted domain failed: %v", err)
	}
	if err := verify("evil.example"); err == nil {
		t.Fatal("name constraint is not effective (a certificate for a non-permitted domain passed verification)")
	}
}

func TestCAKeyPermissionsAndReload(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreateCA(dir, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dir + "/ca.key"); st.Mode().Perm() != 0o600 {
		t.Fatalf("CA private key permissions = %v", st.Mode().Perm())
	}
	if _, err := LoadOrCreateCA(dir, nil); err != nil {
		t.Fatalf("reload: %v", err)
	}
}

func TestConfigRejectsNonLoopbackListen(t *testing.T) {
	cfg := &Config{CA: CAConfig{Dir: "x"}, Profiles: []ProfileConfig{{Name: "a", Listen: "0.0.0.0:1"}}}
	if cfg.Validate() == nil {
		t.Fatal("accepted 0.0.0.0")
	}
	cfg.Profiles[0].Listen = "[::]:1"
	if cfg.Validate() == nil {
		t.Fatal("accepted [::]")
	}
	cfg.Profiles[0].Listen = "127.0.0.1:1"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

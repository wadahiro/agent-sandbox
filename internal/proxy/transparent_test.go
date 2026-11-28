package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func withTransparent(pc *ProfileConfig) {
	pc.Transparent = &TransparentConfig{TLSListen: "127.0.0.1:0", HTTPListen: "127.0.0.1:0", DNSListen: "127.0.0.1:0"}
}

// httpsGet connects directly to the transparent TLS listener (no proxy configured) and issues a GET with SNI=host.
func httpsGet(t *testing.T, addr, host string, roots *x509.CertPool, hdr map[string]string) (int, string, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return 0, "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	tc := tls.Client(c, &tls.Config{ServerName: host, RootCAs: roots, NextProtos: []string{"http/1.1"}})
	if err := tc.Handshake(); err != nil {
		return 0, "", err
	}
	fmt.Fprintf(tc, "GET /api/x HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", host)
	for k, v := range hdr {
		fmt.Fprintf(tc, "%s: %s\r\n", k, v)
	}
	fmt.Fprint(tc, "\r\n")
	res, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		return 0, "", err
	}
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), nil
}

func TestTransparentTLS_PassthroughBySNI(t *testing.T) {
	up, pool := upstreamServer(t, "plain.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello-plain") }))
	fp := newHTTPProxy(t, "", func(string) string { return up.Listener.Addr().String() }) // stands in for name resolution
	pc := ProfileConfig{Allow: []AllowConfig{{Host: `^plain\.test$`, Ports: []int{443}}}}
	withTransparent(&pc)
	s, _ := startProxy(t, pc, false, func(s *Server) { s.cfg.Upstream = &UpstreamConfig{Proxy: "http://" + fp.addr} })
	code, body, err := httpsGet(t, s.addrs["vm1.tls"], "plain.test", pool, nil)
	if err != nil || code != 200 || body != "hello-plain" {
		t.Fatalf("transparent passthrough: code=%d body=%q err=%v", code, body, err)
	}
	// the connection is made to the SNI name, not the original IP
	if got := fp.targetList(); len(got) != 1 || got[0] != "plain.test:443" {
		t.Fatalf("destination received by upstream: %v", got)
	}
}

func TestTransparentTLS_InterceptInjects(t *testing.T) {
	e := newLLMEnv(t, okHandler(), "bearer-file", "", func(s *Server, _ *httptest.Server) {
		withTransparent(&s.cfg.Profiles[0])
	})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(e.s.CA().CertPEM)
	code, body, err := httpsGet(t, e.s.addrs["vm1.tls"], "api.test", pool, map[string]string{"Authorization": "Bearer " + dummyTok})
	if err != nil || code != 200 || body != "ok" {
		t.Fatalf("transparent decryption: code=%d body=%q err=%v", code, body, err)
	}
	if h, _ := e.seen.last(); h.Get("Authorization") != "Bearer "+realTok {
		t.Fatalf("upstream Authorization = %q", h.Get("Authorization"))
	}
	if code, _, _ := httpsGet(t, e.s.addrs["vm1.tls"], "api.test", pool, map[string]string{"Authorization": "Bearer nope"}); code != 403 {
		t.Fatalf("dummy token mismatch: %d", code)
	}
}

func TestTransparentTLS_Denials(t *testing.T) {
	pc := ProfileConfig{Allow: []AllowConfig{{Host: `^ok\.test$`, Ports: []int{443}}}}
	withTransparent(&pc)
	s, _ := startProxy(t, pc, false, nil)
	addr := s.addrs["vm1.tls"]
	closed := func(name string, cfg *tls.Config) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		cfg.InsecureSkipVerify = true
		if err := tls.Client(c, cfg).Handshake(); err == nil {
			t.Errorf("%s: handshake succeeded", name)
		}
	}
	closed("SNI not allowed", &tls.Config{ServerName: "evil.test"})
	closed("no SNI (equivalent to a direct IP)", &tls.Config{})
	closed("name resembling an allowed name", &tls.Config{ServerName: "ok.test.evil.example"})
	// non-TLS bytes
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("GET / HTTP/1.1\r\nHost: ok.test\r\n\r\n"))
	if n, _ := c.Read(make([]byte, 16)); n != 0 {
		t.Error("a response was returned for non-TLS bytes")
	}
}

func TestTransparentHTTP(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "auth="+r.Header.Get("Authorization")+" host="+r.Host)
	}))
	defer backend.Close()
	fp := newHTTPProxy(t, "", func(string) string { return backend.Listener.Addr().String() })
	dir := t.TempDir()
	pc := ProfileConfig{
		Allow: []AllowConfig{{Host: `^plain\.test$`, Ports: []int{80}}},
		Inject: []InjectConfig{{Host: "dedicated.test", Port: 80, Scheme: "http", DummyFile: writeFile(t, dir, "d", dummyTok),
			Token: TokenConfig{Kind: "bearer-file", Path: writeFile(t, dir, "r", realTok)}, Paths: []string{"/v1/*"}}},
	}
	withTransparent(&pc)
	s, _ := startProxy(t, pc, false, func(s *Server) { s.cfg.Upstream = &UpstreamConfig{Proxy: "http://" + fp.addr} })
	get := func(host, path, auth string) (int, string) {
		c, _ := net.Dial("tcp", s.addrs["vm1.http"])
		defer c.Close()
		extra := ""
		if auth != "" {
			extra = "Authorization: " + auth + "\r\n"
		}
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n", path, host, extra)
		res, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if code, body := get("plain.test", "/x", ""); code != 200 || body == "" {
		t.Fatalf("allowed host: %d %q", code, body)
	}
	if got := fp.targetList(); len(got) != 1 || got[0] != "plain.test" {
		t.Fatalf("destination received by upstream (connected using the Host name): %v", got)
	}
	if code, body := get("dedicated.test", "/v1/chat", "Bearer "+dummyTok); code != 200 || !strings.Contains(body, "auth=Bearer "+realTok) {
		t.Fatalf("injection: %d %q", code, body)
	}
	for _, c := range []struct {
		host, path string
		want       int
	}{
		{"denied.test", "/", 403}, {"plain.test:8080", "/", 400}, {"127.0.0.1", "/", 400}, {"dedicated.test", "/admin", 404},
	} {
		if code, _ := get(c.host, c.path, ""); code != c.want {
			t.Errorf("%s%s: %d (want %d)", c.host, c.path, code, c.want)
		}
	}
}

func dnsQuery(t *testing.T, network, addr, name string, typ dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	n, _ := dnsmessage.NewName(name)
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}
	b, _ := q.Pack()
	c, err := net.Dial(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if network == "tcp" {
		c.Write(append([]byte{byte(len(b) >> 8), byte(len(b))}, b...))
		var l [2]byte
		io.ReadFull(c, l[:])
		b = make([]byte, int(l[0])<<8|int(l[1]))
		io.ReadFull(c, b)
	} else {
		c.Write(b)
		buf := make([]byte, 1500)
		k, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		b = buf[:k]
	}
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestTransparentDNS_AnswersOnlyAllowedNames(t *testing.T) {
	dir := t.TempDir()
	pc := ProfileConfig{
		Allow: []AllowConfig{{Host: `^(.+\.)?github\.com$`}, {Host: `^plain\.test$`}},
		Inject: []InjectConfig{{Host: "api.test", Scheme: "https", DummyFile: writeFile(t, dir, "d", "x"),
			Token: TokenConfig{Kind: "bearer-file", Path: writeFile(t, dir, "r", "y")}, Paths: []string{"/*"}}},
	}
	withTransparent(&pc)
	s, _ := startProxy(t, pc, false, nil)
	addr := s.addrs["vm1.dns"]
	for _, network := range []string{"udp", "tcp"} {
		for _, name := range []string{"plain.test.", "api.test.", "api.github.com."} {
			m := dnsQuery(t, network, addr, name, dnsmessage.TypeA)
			if m.Header.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 {
				t.Fatalf("%s %s: rcode=%v answers=%d", network, name, m.Header.RCode, len(m.Answers))
			}
			if ip := m.Answers[0].Body.(*dnsmessage.AResource).A; ip != [4]byte{198, 18, 0, 1} {
				t.Fatalf("%s: returned IP = %v", name, ip)
			}
		}
		if m := dnsQuery(t, network, addr, "plain.test.", dnsmessage.TypeAAAA); m.Header.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 {
			t.Errorf("%s AAAA: expected NODATA, rcode=%v answers=%d", network, m.Header.RCode, len(m.Answers))
		}
		if m := dnsQuery(t, network, addr, "plain.test.", dnsmessage.TypeTXT); len(m.Answers) != 0 {
			t.Errorf("%s answered a TXT query", network)
		}
		for _, name := range []string{"evil.test.", "c2VjcmV0.evil.test.", "github.com.evil.test.", "xgithub.com.", "localhost."} {
			if m := dnsQuery(t, network, addr, name, dnsmessage.TypeA); m.Header.RCode != dnsmessage.RCodeNameError {
				t.Errorf("%s %s: expected NXDOMAIN (rcode=%v)", network, name, m.Header.RCode)
			}
		}
	}
}

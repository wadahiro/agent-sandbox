package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ---- TLS: determine the destination from the ClientHello SNI ----

var errSniffDone = errors.New("sniff done")

// sniffConn records all bytes read. It writes nothing while reading (no alert is sent to the client).
type sniffConn struct {
	net.Conn
	buf []byte
}

func (c *sniffConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if len(c.buf)+n > 64<<10 {
			return 0, errors.New("client hello too large")
		}
		c.buf = append(c.buf, p[:n]...)
	}
	return n, err
}
func (c *sniffConn) Write(p []byte) (int, error) { return len(p), nil }

// sniffSNI reads the ClientHello and returns the SNI. The bytes read are replayed at the start of the returned connection.
func sniffSNI(conn net.Conn) (string, net.Conn, error) {
	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	sc := &sniffConn{Conn: conn}
	var name string
	var got bool
	tc := tlsServerForSniff(sc, func(sni string) { name, got = sni, true })
	tc.Handshake() // GetConfigForClient returns errSniffDone, so this always fails (as expected)
	if !got {
		return "", nil, errors.New("no client hello")
	}
	conn.SetReadDeadline(time.Time{})
	return name, &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(sc.buf), conn)}, nil
}

func (p *profile) serveTransparentTLS(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go p.handleTransparentTLS(c)
	}
}

func (p *profile) handleTransparentTLS(c net.Conn) {
	sni, rc, err := sniffSNI(c)
	host := normHost(sni)
	if err != nil || host == "" || net.ParseIP(host) != nil {
		p.log.Info("transparent-tls", "action", "deny-no-sni") // deny direct-IP connections and ECH (the destination cannot be verified)
		c.Close()
		return
	}
	const port = 443
	if rule := p.findInject("https", host, port); rule != nil {
		p.log.Info("transparent-tls", "host", host, "action", "intercept")
		p.interceptConn(rc, rule)
		return
	}
	rl, ok := allowed(p.allow, host, port)
	if !ok {
		p.log.Info("transparent-tls", "host", host, "action", "deny")
		rc.Close()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	up, err := p.dialTarget(ctx, host, port, rl.private) // connect using the SNI name, not the original IP
	if err != nil {
		p.log.Warn("transparent-tls dial", "host", host, "err", err.Error())
		rc.Close()
		return
	}
	p.log.Info("transparent-tls", "host", host, "action", "tunnel")
	tunnel(rc, up)
}

// ---- Plain HTTP: determine the destination from the Host header ----

func (p *profile) transparentHTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Host
		if hh, ps, err := net.SplitHostPort(h); err == nil {
			if ps != "80" { // Only port 80 was DNATed. Do not let the Host header steer to another port
				http.Error(w, "bad host", http.StatusBadRequest)
				return
			}
			h = hh
		}
		if h == "" || net.ParseIP(h) != nil {
			http.Error(w, "host required", http.StatusBadRequest)
			return
		}
		r.URL.Scheme, r.URL.Host = "http", h
		p.handlePlain(w, r)
	})
}

// ---- DNS: return a dummy IP only for allowed hosts. The upstream DNS is not used ----

// nameKnown reports whether the name may be answered over DNS (matches an allow regular expression, or is a host subject to injection).
func (p *profile) nameKnown(name string) bool {
	name = normHost(name)
	for _, r := range p.allow {
		if r.re.MatchString(name) {
			return true
		}
	}
	for _, r := range p.inject {
		if r.host == name {
			return true
		}
	}
	return false
}

func (p *profile) dnsAnswer(req []byte, ans netip.Addr) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(req); err != nil || len(m.Questions) != 1 || m.Header.Response {
		return nil
	}
	q := m.Questions[0]
	resp := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: m.Header.ID, Response: true, RecursionDesired: m.Header.RecursionDesired, RecursionAvailable: true},
		Questions: m.Questions,
	}
	known := q.Class == dnsmessage.ClassINET && p.nameKnown(q.Name.String())
	switch {
	case !known:
		resp.Header.RCode = dnsmessage.RCodeNameError
		p.log.Info("dns", "name", q.Name.String(), "type", q.Type.String(), "action", "nxdomain")
	case q.Type == dnsmessage.TypeA && ans.Is4():
		resp.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: ans.As4()},
		}}
	default: // AAAA etc.: the name exists but has no data (NODATA)
	}
	out, err := resp.Pack()
	if err != nil {
		return nil
	}
	return out
}

func (p *profile) serveDNSUDP(pc net.PacketConn, ans netip.Addr) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		req := append([]byte(nil), buf[:n]...)
		go func() {
			if out := p.dnsAnswer(req, ans); out != nil {
				pc.WriteTo(out, from)
			}
		}()
	}
}

func (p *profile) serveDNSTCP(ln net.Listener, ans netip.Addr) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			var l [2]byte
			if _, err := io.ReadFull(c, l[:]); err != nil {
				return
			}
			req := make([]byte, binary.BigEndian.Uint16(l[:]))
			if _, err := io.ReadFull(c, req); err != nil {
				return
			}
			if out := p.dnsAnswer(req, ans); out != nil {
				var h [2]byte
				binary.BigEndian.PutUint16(h[:], uint16(len(out)))
				c.Write(append(h[:], out...))
			}
		}()
	}
}

func lowerTrim(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"syscall"
	"time"
)

var errBlockedAddr = errors.New("destination address not permitted")

type dialer struct {
	// allowLoopback is for injection from tests only (it cannot be set from the config file).
	allowLoopback bool
	// roots is used to verify connections to https proxies (the system roots if nil).
	roots *x509.CertPool
}

// control checks the actual destination IP after name resolution, immediately before connecting (so that even if DNS is manipulated, the host's
// local services and private networks cannot be reached). It does not apply to connections through an upstream proxy.
func (d *dialer) control(private bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return errBlockedAddr
		}
		if d.allowLoopback && ip.IsLoopback() {
			return nil
		}
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return fmt.Errorf("%w: %s", errBlockedAddr, ip)
		}
		if !private && (ip.IsPrivate() || inCGNAT(ip)) {
			return fmt.Errorf("%w: %s", errBlockedAddr, ip)
		}
		return nil
	}
}

func inCGNAT(ip net.IP) bool {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return n.Contains(ip)
}

// dialDirect connects directly, with restrictions.
func (d *dialer) dialDirect(ctx context.Context, host string, port int, private bool) (net.Conn, error) {
	nd := net.Dialer{Timeout: 15 * time.Second, Control: d.control(private)}
	return nd.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

// dialUpstream returns a tunnel to host:port through an upstream proxy (trusted by configuration; loopback is allowed).
func (d *dialer) dialUpstream(ctx context.Context, up *url.URL, host string, port int) (net.Conn, error) {
	switch up.Scheme {
	case "http", "https":
		return d.dialHTTPProxy(ctx, up, host, port)
	case "socks5", "socks5h":
		return dialSOCKS5(ctx, up, host, port)
	}
	return nil, fmt.Errorf("unsupported proxy scheme %q", up.Scheme)
}

func (d *dialer) dialHTTPProxy(ctx context.Context, up *url.URL, host string, port int) (net.Conn, error) {
	nd := net.Dialer{Timeout: 15 * time.Second}
	var c net.Conn
	var err error
	if up.Scheme == "https" {
		td := tls.Dialer{NetDialer: &nd, Config: &tls.Config{ServerName: up.Hostname(), RootCAs: d.roots, MinVersion: tls.VersionTLS12}}
		c, err = td.DialContext(ctx, "tcp", up.Host)
	} else {
		c, err = nd.DialContext(ctx, "tcp", up.Host)
	}
	if err != nil {
		return nil, err
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	c.SetDeadline(time.Now().Add(30 * time.Second))
	auth := ""
	if up.User != nil {
		pw, _ := up.User.Password()
		auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(up.User.Username()+":"+pw)) + "\r\n"
	}
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, auth); err != nil {
		c.Close()
		return nil, err
	}
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		c.Close()
		return nil, err
	}
	if len(line) < 12 || line[9:12] != "200" {
		c.Close()
		return nil, fmt.Errorf("upstream proxy refused CONNECT: %q", line[:min(len(line), 20)])
	}
	for { // skip the headers
		l, err := br.ReadString('\n')
		if err != nil {
			c.Close()
			return nil, err
		}
		if l == "\r\n" || l == "\n" {
			break
		}
	}
	c.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		b, _ := br.Peek(br.Buffered())
		return &prefixConn{Conn: c, r: io.MultiReader(bytesReader(b), c)}, nil
	}
	return c, nil
}

// dialSOCKS5 issues a CONNECT over SOCKS5 (RFC 1928/1929). The destination is always passed as a domain name
// (name resolution happens on the proxy side; it is never resolved locally, which would leak it).
func dialSOCKS5(ctx context.Context, up *url.URL, host string, port int) (net.Conn, error) {
	if len(host) > 255 {
		return nil, errors.New("socks5: host too long")
	}
	nd := net.Dialer{Timeout: 15 * time.Second}
	c, err := nd.DialContext(ctx, "tcp", up.Host)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Conn, error) { c.Close(); return nil, err }
	c.SetDeadline(time.Now().Add(30 * time.Second))
	methods := []byte{0x00}
	if up.User != nil {
		methods = []byte{0x00, 0x02}
	}
	if _, err := c.Write(append([]byte{5, byte(len(methods))}, methods...)); err != nil {
		return fail(err)
	}
	var rep [2]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return fail(err)
	}
	if rep[0] != 5 {
		return fail(errors.New("socks5: bad version"))
	}
	switch rep[1] {
	case 0x00:
	case 0x02:
		if up.User == nil {
			return fail(errors.New("socks5: proxy requires authentication"))
		}
		user := up.User.Username()
		pass, _ := up.User.Password()
		if len(user) > 255 || len(pass) > 255 {
			return fail(errors.New("socks5: credentials too long"))
		}
		msg := append([]byte{1, byte(len(user))}, user...)
		msg = append(append(msg, byte(len(pass))), pass...)
		if _, err := c.Write(msg); err != nil {
			return fail(err)
		}
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			return fail(err)
		}
		if rep[1] != 0 {
			return fail(errors.New("socks5: authentication failed"))
		}
	default:
		return fail(errors.New("socks5: no acceptable authentication method"))
	}
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return fail(err)
	}
	if h[1] != 0 {
		return fail(fmt.Errorf("socks5: connect failed (code %d)", h[1]))
	}
	var skip int
	switch h[3] {
	case 1:
		skip = 4 + 2
	case 4:
		skip = 16 + 2
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return fail(err)
		}
		skip = int(l[0]) + 2
	default:
		return fail(errors.New("socks5: bad address type"))
	}
	if _, err := io.CopyN(io.Discard, c, int64(skip)); err != nil {
		return fail(err)
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

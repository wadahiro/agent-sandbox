package proxy

import (
	"bytes"
	"io"
	"net"
	"sync"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(append([]byte(nil), b...)) }

// prefixConn returns bytes that were read ahead (by Hijack/buffered reads) first. Discarding them would stall the handshake.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// tunnel copies bytes bidirectionally between two connections.
func tunnel(a, b net.Conn) {
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

// onceListener returns only a single connection and blocks a second Accept until that connection is closed.
type onceListener struct {
	c    net.Conn
	once sync.Once
	done chan struct{}
}

func newOnceListener(c net.Conn) *onceListener {
	l := &onceListener{done: make(chan struct{})}
	l.c = &notifyConn{Conn: c, closed: func() { l.once.Do(func() { close(l.done) }) }}
	return l
}

func (l *onceListener) Accept() (net.Conn, error) {
	if c := l.c; c != nil {
		l.c = nil
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *onceListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *onceListener) Addr() net.Addr { return &net.TCPAddr{} }

type notifyConn struct {
	net.Conn
	closed func()
}

func (c *notifyConn) Close() error { c.closed(); return c.Conn.Close() }

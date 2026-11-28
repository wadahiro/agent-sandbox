package proxy

import (
	"crypto/tls"
	"net"
)

// tlsServerForSniff creates a tls.Server that reports the SNI as soon as it receives the ClientHello and then aborts the handshake.
func tlsServerForSniff(c net.Conn, onHello func(sni string)) *tls.Conn {
	return tls.Server(c, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			onHello(h.ServerName)
			return nil, errSniffDone
		},
	})
}

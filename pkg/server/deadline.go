package server

import (
	"crypto/tls"
	"net"
	"time"
)

// tcpWriteTimeout bounds each write of a reply to a TCP or DoT client. The DNS
// library writes stream replies with no deadline of its own.
const tcpWriteTimeout = 2 * time.Second

// streamListener is the TCP or, with cfg, DoT listener over raw. Each write
// to a client must finish within tcpWriteTimeout.
func streamListener(raw net.Listener, cfg *tls.Config) net.Listener {
	var l net.Listener = &writeDeadlineListener{Listener: raw}
	if cfg != nil {
		return tls.NewListener(l, cfg)
	}
	return l
}

// writeDeadlineListener gives every accepted connection a write deadline.
type writeDeadlineListener struct {
	net.Listener
}

func (l *writeDeadlineListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &writeDeadlineConn{Conn: c}, nil
}

// writeDeadlineConn fails a write that a client does not read in time.
type writeDeadlineConn struct {
	net.Conn
}

func (c *writeDeadlineConn) Write(b []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(tcpWriteTimeout)); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

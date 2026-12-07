package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mulgadc/northstar/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pipeListener accepts the in-memory connections a test hands it.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

// stallConn reports the first write after armed is set, and its error.
type stallConn struct {
	net.Conn

	armed   atomic.Bool
	entered chan struct{}
	once    sync.Once
	werr    chan error
}

func (c *stallConn) Write(b []byte) (int, error) {
	if !c.armed.Load() {
		return c.Conn.Write(b)
	}
	c.once.Do(func() { close(c.entered) })
	n, err := c.Conn.Write(b)
	select {
	case c.werr <- err:
	default:
	}
	return n, err
}

// selfSigned writes a private test certificate and key, and returns their paths.
func selfSigned(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "northstar.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certPath, keyPath
}

// A TCP or DoT client that stops reading a protected reply cannot hold the
// reply's send gate: the write fails at its deadline, the protected reload
// returns, and a fresh UDP query gets the new version. The listeners are the
// server's own, over in-memory connections.
func TestStalledStreamWrite_ReleasesTheGate(t *testing.T) {
	const v1 = "version = 1.0\n[domain]\ndomain = \"pilot.test\"\nfence = 1\n[[records]]\ndomain = \"web.\"\naddress = \"10.9.0.1\"\n"
	const v2 = "version = 1.0\n[domain]\ndomain = \"pilot.test\"\nfence = 2\n[[records]]\ndomain = \"\"\naddress = \"10.0.0.1\"\n"
	certPath, keyPath := selfSigned(t)
	for _, dot := range []bool{false, true} {
		t.Run(fmt.Sprintf("dot=%v", dot), func(t *testing.T) {
			dir := t.TempDir()
			zoneFile := filepath.Join(dir, "pilot.test.toml")
			require.NoError(t, os.WriteFile(zoneFile, []byte(v1), 0o600))
			cfg := config.ServerConfig{ZoneDir: dir}
			if dot {
				cfg.DotListen, cfg.TLSCert, cfg.TLSKey = "pipe", certPath, keyPath
			}
			s, err := NewServer(cfg)
			require.NoError(t, err)
			require.NoError(t, s.Protect("pilot.test", config.ZoneVersion{Fence: 1}))
			require.NoError(t, s.Reload())

			pl := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
			s.listen = func(string, string) (net.Listener, error) { return pl, nil }
			if dot {
				require.NoError(t, s.listenDoT())
			} else {
				require.NoError(t, s.listenUDPTCP("127.0.0.1:0"))
			}
			t.Cleanup(func() { _ = s.Shutdown(context.Background()) })

			clientEnd, serverEnd := net.Pipe()
			t.Cleanup(func() { _ = clientEnd.Close() })
			require.NoError(t, clientEnd.SetReadDeadline(time.Now().Add(15*time.Second)))
			sc := &stallConn{Conn: serverEnd, entered: make(chan struct{}), werr: make(chan error, 1)}
			pl.conns <- sc
			client := clientEnd
			if dot {
				// TLS 1.2 sends any session ticket inside the handshake, so the
				// client has read every handshake byte before it stops reading.
				tc := tls.Client(clientEnd, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12})
				require.NoError(t, tc.Handshake())
				client = tc
			}
			sc.armed.Store(true)

			q := new(dns.Msg)
			q.SetQuestion("web.pilot.test.", dns.TypeA)
			packed, err := q.Pack()
			require.NoError(t, err)
			_, err = client.Write(binary.BigEndian.AppendUint16(nil, uint16(len(packed))))
			require.NoError(t, err)
			_, err = client.Write(packed)
			require.NoError(t, err)
			<-sc.entered
			if !dot {
				// The client takes one byte, so the reply frame is left partial.
				_, err = io.ReadFull(clientEnd, make([]byte, 1))
				require.NoError(t, err)
			}

			require.NoError(t, os.WriteFile(zoneFile, []byte(v2), 0o600))
			done := make(chan config.ZoneVersion, 1)
			go func() {
				v, err := s.ReloadZoneServed("pilot.test")
				assert.NoError(t, err)
				done <- v
			}()
			select {
			case v := <-done:
				assert.Equal(t, uint64(2), v.Fence)
			case <-time.After(10 * time.Second):
				t.Fatal("the reload is still blocked by the stalled write")
			}
			select {
			case err := <-sc.werr:
				require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			default:
				t.Fatal("the reload returned before the stalled write ended")
			}
			// The connection is closed, so no later reply can follow the
			// partial frame: a second query cannot even be sent.
			_, err = client.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(packed))), packed...))
			require.Error(t, err, "the server closed the connection after the failed write")
			_, err = client.Read(make([]byte, 512))
			require.Error(t, err)
			assert.NotErrorIs(t, err, os.ErrDeadlineExceeded)
			if !dot {
				assert.ErrorIs(t, err, io.EOF)
			}

			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			require.NoError(t, err)
			udp := &dns.Server{PacketConn: pc, Handler: s.handler}
			go func() { _ = udp.ActivateAndServe() }()
			t.Cleanup(func() { _ = udp.Shutdown() })
			r, _, err := (&dns.Client{}).Exchange(q, pc.LocalAddr().String())
			require.NoError(t, err)
			assert.Empty(t, r.Answer, "the withdrawn name is absent")
			assert.True(t, r.Authoritative)
		})
	}
}

// deadlineCounter counts the write deadlines set on a connection.
type deadlineCounter struct {
	net.Conn

	n atomic.Int32
}

func (c *deadlineCounter) SetWriteDeadline(d time.Time) error {
	c.n.Add(1)
	return c.Conn.SetWriteDeadline(d)
}

// Only a server with a protected or held zone sets stream write deadlines; an
// unguarded server keeps the transport behaviour it had before.
func TestStreamDeadline_OnlyWithTheGuard(t *testing.T) {
	const v1 = "version = 1.0\n[domain]\ndomain = \"pilot.test\"\nfence = 1\n[[records]]\ndomain = \"web.\"\naddress = \"10.9.0.1\"\n"
	certPath, keyPath := selfSigned(t)
	for _, guarded := range []bool{false, true} {
		for _, dot := range []bool{false, true} {
			t.Run(fmt.Sprintf("guarded=%v/dot=%v", guarded, dot), func(t *testing.T) {
				dir := t.TempDir()
				require.NoError(t, os.WriteFile(filepath.Join(dir, "pilot.test.toml"), []byte(v1), 0o600))
				cfg := config.ServerConfig{ZoneDir: dir}
				if dot {
					cfg.DotListen, cfg.TLSCert, cfg.TLSKey = "pipe", certPath, keyPath
				}
				s, err := NewServer(cfg)
				require.NoError(t, err)
				if guarded {
					require.NoError(t, s.Protect("pilot.test", config.ZoneVersion{Fence: 1}))
				}
				require.NoError(t, s.Reload())
				pl := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
				s.listen = func(string, string) (net.Listener, error) { return pl, nil }
				if dot {
					require.NoError(t, s.listenDoT())
				} else {
					require.NoError(t, s.listenUDPTCP("127.0.0.1:0"))
				}
				t.Cleanup(func() { _ = s.Shutdown(context.Background()) })

				clientEnd, serverEnd := net.Pipe()
				t.Cleanup(func() { _ = clientEnd.Close() })
				require.NoError(t, clientEnd.SetDeadline(time.Now().Add(10*time.Second)))
				dc := &deadlineCounter{Conn: serverEnd}
				pl.conns <- dc
				client := clientEnd
				if dot {
					client = tls.Client(clientEnd, &tls.Config{InsecureSkipVerify: true})
				}
				co := &dns.Conn{Conn: client}
				q := new(dns.Msg)
				q.SetQuestion("web.pilot.test.", dns.TypeA)
				require.NoError(t, co.WriteMsg(q))
				r, err := co.ReadMsg()
				require.NoError(t, err)
				require.Len(t, r.Answer, 1)
				assert.Equal(t, guarded, dc.n.Load() > 0, "write deadlines set: %d", dc.n.Load())
			})
		}
	}
}

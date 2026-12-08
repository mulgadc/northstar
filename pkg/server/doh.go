package server

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/miekg/dns"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
)

const (
	dohPath        = "/dns-query"
	dohContentType = "application/dns-message"
	dohMaxBody     = 65535
)

// listenDoH binds the DNS-over-HTTPS (RFC 8484) listener when configured. It
// reuses the same dns.Handler as the UDP/TCP/DoT paths via a capturing
// ResponseWriter, so zone lookups and recursion behave identically.
func (s *Server) listenDoH() error {
	if s.cfg.DohListen == "" {
		return nil
	}
	if s.cfg.TLSCert == "" || s.cfg.TLSKey == "" {
		return fmt.Errorf("doh_listen set but tls_cert/tls_key missing")
	}

	cert, err := tls.LoadX509KeyPair(s.cfg.TLSCert, s.cfg.TLSKey)
	if err != nil {
		return fmt.Errorf("load TLS keypair: %w", err)
	}

	l, err := tls.Listen("tcp", s.cfg.DohListen, &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		return fmt.Errorf("bind doh %s: %w", s.cfg.DohListen, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc(dohPath, s.serveDoH)
	httpSrv := &http.Server{Handler: mux, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}

	s.trackHTTP(httpSrv)
	go func() {
		slog.Info("northstar: listener started", "net", "doh", "addr", s.cfg.DohListen)
		if err := httpSrv.Serve(l); err != nil && err != http.ErrServerClosed {
			slog.Error("northstar: listener stopped", "net", "doh", "addr", s.cfg.DohListen, "error", err)
		}
	}()
	return nil
}

// serveDoH handles both GET (?dns=base64url) and POST (application/dns-message)
// wire-format requests per RFC 8484.
func (s *Server) serveDoH(w http.ResponseWriter, r *http.Request) {
	var wire []byte
	var err error

	switch r.Method {
	case http.MethodGet:
		b64 := r.URL.Query().Get("dns")
		if b64 == "" {
			http.Error(w, "missing dns parameter", http.StatusBadRequest)
			return
		}
		wire, err = base64.RawURLEncoding.DecodeString(b64)
	case http.MethodPost:
		if r.Header.Get("Content-Type") != dohContentType {
			http.Error(w, "unsupported content-type", http.StatusUnsupportedMediaType)
			return
		}
		wire, err = io.ReadAll(io.LimitReader(r.Body, dohMaxBody))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err != nil || len(wire) == 0 {
		http.Error(w, "invalid dns message", http.StatusBadRequest)
		return
	}

	req := new(dns.Msg)
	if err := req.Unpack(wire); err != nil {
		http.Error(w, "malformed dns message", http.StatusBadRequest)
		return
	}

	// Continue an inbound trace when the DoH client sent a traceparent header;
	// UDP/TCP/DoT queries have no such wire-level context and root a new trace.
	ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))

	dw := &dohResponseWriter{remote: r.RemoteAddr, w: w}
	s.handler.ServeDNSContext(ctx, dw, req)
	switch {
	case dw.packErr != nil:
		http.Error(w, "failed to pack response", http.StatusInternalServerError)
	case dw.msg == nil:
		http.Error(w, "no response", http.StatusInternalServerError)
	}
}

// dohResponseWriter adapts an HTTP request to dns.ResponseWriter. WriteMsg
// writes and flushes the HTTP response itself, so the reply leaves inside the
// handler's send. RemoteAddr reports a TCP address: DoH is a stream transport.
type dohResponseWriter struct {
	remote  string
	w       http.ResponseWriter
	msg     *dns.Msg
	packErr error
}

var _ dns.ResponseWriter = (*dohResponseWriter)(nil)

func (d *dohResponseWriter) WriteMsg(m *dns.Msg) error {
	out, err := m.Pack()
	if err != nil {
		d.packErr = err
		return err
	}
	d.msg = m
	d.w.Header().Set("Content-Type", dohContentType)
	if _, err := d.w.Write(out); err != nil {
		slog.Debug("failed to write DoH response", "error", err)
		return err
	}
	if f, ok := d.w.(http.Flusher); ok {
		f.Flush()
	}
	return nil
}

// RemoteAddr reports the HTTP client address. An unresolvable one returns an
// address with no IP rather than loopback: the recursion policy trusts loopback
// unconditionally, so falling back to it would let any client that can make this
// string unparseable recurse. Fail closed instead.
func (d *dohResponseWriter) RemoteAddr() net.Addr {
	if addr, err := net.ResolveTCPAddr("tcp", d.remote); err == nil {
		return addr
	}
	return &net.TCPAddr{}
}

func (d *dohResponseWriter) LocalAddr() net.Addr { return &net.TCPAddr{} }
func (d *dohResponseWriter) Write(b []byte) (int, error) {
	m := new(dns.Msg)
	if err := m.Unpack(b); err != nil {
		return 0, err
	}
	if err := d.WriteMsg(m); err != nil {
		return 0, err
	}
	return len(b), nil
}
func (d *dohResponseWriter) Transport() string   { return "doh" }
func (d *dohResponseWriter) Close() error        { return nil }
func (d *dohResponseWriter) TsigStatus() error   { return nil }
func (d *dohResponseWriter) TsigTimersOnly(bool) {}
func (d *dohResponseWriter) Hijack()             {}

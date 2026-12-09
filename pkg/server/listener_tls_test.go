package server_test

import (
	"crypto/tls"
	"slices"
	"testing"

	"github.com/mulgadc/bluebottle/pkg/tlsconfig"
)

func TestTLSListenersRejectTLS12(t *testing.T) {
	_, _, dotAddr, dohAddr := startServer(t, t.TempDir(), nil)
	for name, addr := range map[string]string{"dot": dotAddr, "doh": dohAddr} {
		t.Run(name, func(t *testing.T) {
			conn, err := tls.Dial("tcp", addr, &tls.Config{
				InsecureSkipVerify: true,
				MaxVersion:         tls.VersionTLS12,
			})
			if err == nil {
				_ = conn.Close()
				t.Fatalf("TLS 1.2 client connected to %s; want a handshake failure", name)
			}
		})
	}
}

func TestTLSListenersNegotiateTLS13WithPinnedCurves(t *testing.T) {
	_, _, dotAddr, dohAddr := startServer(t, t.TempDir(), nil)
	for name, addr := range map[string]string{"dot": dotAddr, "doh": dohAddr} {
		t.Run(name, func(t *testing.T) {
			conn, err := tls.Dial("tcp", addr, &tls.Config{
				InsecureSkipVerify: true,
				CurvePreferences:   tlsconfig.Curves,
			})
			if err != nil {
				t.Fatalf("dial %s: %v", name, err)
			}
			defer conn.Close()
			state := conn.ConnectionState()
			if state.Version != tls.VersionTLS13 {
				t.Errorf("version = %s, want TLS 1.3", tls.VersionName(state.Version))
			}
			if !slices.Contains(tlsconfig.Curves, state.CurveID) {
				t.Errorf("curve = %v, want one of %v", state.CurveID, tlsconfig.Curves)
			}
		})
	}
}

func TestTLSListenersRejectCurvesOutsideList(t *testing.T) {
	_, _, dotAddr, dohAddr := startServer(t, t.TempDir(), nil)
	for name, addr := range map[string]string{"dot": dotAddr, "doh": dohAddr} {
		t.Run(name, func(t *testing.T) {
			conn, err := tls.Dial("tcp", addr, &tls.Config{
				InsecureSkipVerify: true,
				CurvePreferences:   []tls.CurveID{tls.CurveP256},
			})
			if err == nil {
				_ = conn.Close()
				t.Fatalf("P-256-only client connected to %s; want a handshake failure", name)
			}
		})
	}
}

package backend_test

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mulgadc/northstar/pkg/backend"
	"github.com/mulgadc/northstar/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// blockingWriter holds WriteMsg until release is closed.
type blockingWriter struct {
	fakeResponseWriter

	entered  chan struct{}
	release  chan struct{}
	finished atomic.Bool
}

func (b *blockingWriter) WriteMsg(m *dns.Msg) error {
	close(b.entered)
	<-b.release
	b.msg = m
	b.finished.Store(true)
	return nil
}

// A protected reload that withdraws a name returns only after a reply that the
// handler is already writing from the old version has been written.
func TestProtectedApex_ReloadWaitsForTheHandlerWrite(t *testing.T) {
	db := newProtectedDB(t)
	served := installBody(t, db, "pilot.test", pilotBody)
	require.NoError(t, db.Protect("pilot.test", served))
	h := backend.NewHandler(db, backend.NewUpstream(nil), backend.NewRecursionPolicy(false, nil))

	w := &blockingWriter{entered: make(chan struct{}), release: make(chan struct{})}
	m := new(dns.Msg)
	m.SetQuestion("web.pilot.test.", dns.TypeA)
	go h.ServeDNS(w, m)
	<-w.entered

	path := filepath.Join(t.TempDir(), "pilot.test.toml")
	require.NoError(t, os.WriteFile(path, []byte("version = 1.0\n[domain]\ndomain = \"pilot.test\"\nfence = 2\n"), 0o600))
	cand, err := config.ReadZone(path, time.Now(), nil)
	require.NoError(t, err)
	done := make(chan bool, 1)
	go func() {
		_, err := db.InstallZone(cand)
		assert.NoError(t, err)
		done <- w.finished.Load()
	}()

	select {
	case <-done:
		t.Fatal("the reload returned while the old reply was still being written")
	case <-time.After(200 * time.Millisecond):
	}
	close(w.release)
	assert.True(t, <-done, "the reload returns after the old reply is written")
	assert.Equal(t, []string{"10.9.0.1"}, addrs(w.msg.Answer))
	r := askHandler(t, h, "web.pilot.test", dns.TypeA)
	assert.Empty(t, addrs(r.Answer), "a later query sees the withdrawal")
}

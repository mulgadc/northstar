package server_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
	"github.com/mulgadc/northstar/pkg/config"
	"github.com/mulgadc/northstar/pkg/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A Reload before Start merges a stale alias with the exact key. The first
// Protect does not trust that apex: with the exact key missing at Start it is
// held, and the next exact-key load serves only the exact records.
func TestProtectedApex_PreloadedAliasHeldAtStart(t *testing.T) {
	stale, current := pilotZone(1, "10.9.0.1"), pilotZone(2, "")
	other := "version = 1.0\n[domain]\ndomain = \"other.test\"\n[[records]]\ndomain = \"\"\naddress = \"10.7.0.1\"\n"
	floor := config.ZoneVersion{Fence: 2, ETag: fakeETag(current)}
	st, s3srv := newZoneStore(t, map[string]string{"Pilot.test.toml": stale, "pilot.test.toml": current, "other.test.toml": other})
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	srv, err := server.NewServer(config.ServerConfig{
		Listen:       addr,
		SyncInterval: 3600,
		S3:           config.S3Config{Endpoint: s3srv.URL, Region: "us-east-1", Bucket: "northstar", AccessKey: "AKIATEST", SecretKey: "secret"},
	})
	require.NoError(t, err)
	require.NoError(t, srv.Reload())
	require.NoError(t, srv.Protect("pilot.test", floor))
	st.set("pilot.test.toml", "")
	require.NoError(t, srv.Start(context.Background()))
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	assert.Equal(t, dns.RcodeServerFailure, query(t, addr, "web.pilot.test", dns.TypeA).Rcode)
	assert.Equal(t, []string{"10.7.0.1"}, answerAddrs(query(t, addr, "other.test", dns.TypeA)))

	st.set("pilot.test.toml", current)
	served, err := srv.ReloadZoneServed("pilot.test")
	require.NoError(t, err)
	assert.Equal(t, floor, served)
	r := query(t, addr, "web.pilot.test", dns.TypeA)
	assert.Empty(t, r.Answer)
	assert.True(t, r.Authoritative)
	assert.Equal(t, []string{"10.0.0.1"}, answerAddrs(query(t, addr, "pilot.test", dns.TypeA)))
}

// A protected zone on disk keeps its served body when another body at the same
// fence is reloaded, and a disk reload still reports no ETag.
func TestProtectedApex_DiskReloadKeepsTheServedBody(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pilot.test.toml")
	require.NoError(t, os.WriteFile(path, []byte(pilotZone(2, "10.9.0.1")), 0o600))
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	srv, err := server.NewServer(config.ServerConfig{Listen: addr, ZoneDir: dir, SyncInterval: 3600})
	require.NoError(t, err)
	require.NoError(t, srv.Protect("pilot.test", config.ZoneVersion{Fence: 2}))
	require.NoError(t, srv.Start(context.Background()))
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	assert.Equal(t, []string{"10.9.0.1"}, answerAddrs(query(t, addr, "web.pilot.test", dns.TypeA)))

	require.NoError(t, os.WriteFile(path, []byte(pilotZone(2, "")), 0o600))
	served, err := srv.ReloadZoneServed("pilot.test")
	require.ErrorIs(t, err, config.ErrZoneRefused)
	assert.Equal(t, config.ZoneVersion{Fence: 2}, served)
	etag, err := srv.ReloadZoneVersion("pilot.test")
	require.Error(t, err)
	assert.Empty(t, etag)
	r := query(t, addr, "web.pilot.test", dns.TypeA)
	assert.Equal(t, []string{"10.9.0.1"}, answerAddrs(r))
	assert.True(t, r.Authoritative)

	require.NoError(t, os.WriteFile(path, []byte(pilotZone(3, "")), 0o600))
	served, err = srv.ReloadZoneServed("pilot.test")
	require.NoError(t, err)
	assert.Equal(t, config.ZoneVersion{Fence: 3}, served)
	r = query(t, addr, "web.pilot.test", dns.TypeA)
	assert.Empty(t, r.Answer)
	assert.True(t, r.Authoritative)
}

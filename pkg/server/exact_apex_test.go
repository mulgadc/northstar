package server_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/mulgadc/northstar/pkg/config"
	"github.com/mulgadc/northstar/pkg/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startOnStore(t *testing.T, objects map[string]string, setup func(*server.Server)) (*zoneStore, *server.Server, string) {
	t.Helper()
	st, s3srv := newZoneStore(t, objects)
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	srv, err := server.NewServer(config.ServerConfig{
		Listen:       addr,
		SyncInterval: 3600,
		S3:           config.S3Config{Endpoint: s3srv.URL, Region: "us-east-1", Bucket: "northstar", AccessKey: "AKIATEST", SecretKey: "secret"},
	})
	require.NoError(t, err)
	if setup != nil {
		setup(srv)
	}
	require.NoError(t, srv.Start(context.Background()))
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	return st, srv, addr
}

// A restart with a stale body under another spelling or another prefix of a
// protected apex key serves only the exact key. After the reload acknowledges
// the floor, the withdrawn name has no answer.
func TestProtectedApex_RestartReadsOnlyTheExactKey(t *testing.T) {
	stale, current := pilotZone(1, "10.9.0.1"), pilotZone(2, "")
	floor := config.ZoneVersion{Fence: 2, ETag: fakeETag(current)}
	for _, aliasKey := range []string{"Pilot.test.toml", "archive/pilot.test.toml"} {
		t.Run(aliasKey, func(t *testing.T) {
			_, srv, addr := startOnStore(t, map[string]string{
				aliasKey:          stale,
				"pilot.test.toml": current,
			}, func(srv *server.Server) { require.NoError(t, srv.Protect("pilot.test", floor)) })

			served, err := srv.ReloadZoneServed("pilot.test")
			require.NoError(t, err)
			assert.Equal(t, floor, served)
			r := query(t, addr, "web.pilot.test", dns.TypeA)
			assert.Empty(t, r.Answer, "the withdrawn name is absent after the acknowledgement")
			assert.True(t, r.Authoritative)
			assert.Equal(t, []string{"10.0.0.1"}, answerAddrs(query(t, addr, "pilot.test", dns.TypeA)))
		})
	}
}

// A held apex given the ETag of an unfenced body as its first floor loads
// that body and answers from it.
func TestProtectedApex_FirstFloorAtFenceZeroAnswers(t *testing.T) {
	body := pilotZone(0, "10.9.0.5")
	_, srv, addr := startOnStore(t, map[string]string{"pilot.test.toml": body},
		func(srv *server.Server) { require.NoError(t, srv.Hold("pilot.test")) })
	assert.Equal(t, dns.RcodeServerFailure, query(t, addr, "web.pilot.test", dns.TypeA).Rcode)

	floor := config.ZoneVersion{ETag: fakeETag(body)}
	require.NoError(t, srv.Protect("pilot.test", floor))
	served, err := srv.ReloadZoneServed("pilot.test")
	require.NoError(t, err)
	assert.Equal(t, floor, served)
	assert.Equal(t, []string{"10.9.0.5"}, answerAddrs(query(t, addr, "web.pilot.test", dns.TypeA)))
}

// A zone is first protected or held before Start. After Start, a zone
// already registered takes floor updates and holds; a new one is refused.
func TestProtect_RegisteredBeforeStart(t *testing.T) {
	v1, v2 := pilotZone(1, "10.9.0.1"), pilotZone(2, "")
	other := "version = 1.0\n[domain]\ndomain = \"other.test\"\n[[records]]\ndomain = \"\"\naddress = \"10.7.0.1\"\n"
	st, srv, addr := startOnStore(t, map[string]string{"pilot.test.toml": v1, "other.test.toml": other},
		func(srv *server.Server) {
			require.NoError(t, srv.Protect("pilot.test", config.ZoneVersion{Fence: 1, ETag: fakeETag(v1)}))
		})
	assert.Equal(t, []string{"10.9.0.1"}, answerAddrs(query(t, addr, "web.pilot.test", dns.TypeA)))

	require.Error(t, srv.Protect("other.test", config.ZoneVersion{Fence: 1}))
	require.Error(t, srv.Hold("other.test"))
	assert.Equal(t, []string{"10.7.0.1"}, answerAddrs(query(t, addr, "other.test", dns.TypeA)), "a refused zone is not guarded")

	require.NoError(t, srv.Hold("Pilot.Test"))
	assert.Equal(t, dns.RcodeServerFailure, query(t, addr, "web.pilot.test", dns.TypeA).Rcode)
	floor := config.ZoneVersion{Fence: 2, ETag: fakeETag(v2)}
	require.NoError(t, srv.Protect("pilot.test", floor))
	st.set("pilot.test.toml", v2)
	served, err := srv.ReloadZoneServed("pilot.test")
	require.NoError(t, err)
	assert.Equal(t, floor, served)
	assert.Empty(t, query(t, addr, "web.pilot.test", dns.TypeA).Answer)
}

// An apex with a "toml" label reloads from its object, and a body there that
// declares another apex is refused.
func TestReloadZoneServed_TomlLabel(t *testing.T) {
	const name = "apps.toml.example"
	body := fmt.Sprintf("version = 1.0\n[domain]\ndomain = %q\n[[records]]\ndomain = \"\"\naddress = \"10.7.0.9\"\n", strings.ToUpper(name))
	st, srv, addr := startOnStore(t, map[string]string{"other.test.toml": strings.Replace(body, strings.ToUpper(name), "other.test", 1)}, nil)

	st.set(name+".toml", body)
	served, err := srv.ReloadZoneServed(name)
	require.NoError(t, err)
	assert.Equal(t, fakeETag(body), served.ETag)
	assert.Equal(t, []string{"10.7.0.9"}, answerAddrs(query(t, addr, name, dns.TypeA)))

	st.set(name+".toml", strings.Replace(body, strings.ToUpper(name), "apps.example", 1))
	_, err = srv.ReloadZoneServed(name)
	require.Error(t, err)
	assert.Equal(t, []string{"10.7.0.9"}, answerAddrs(query(t, addr, name, dns.TypeA)), "the served version is kept")
}

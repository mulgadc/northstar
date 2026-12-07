package backend_test

import (
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mulgadc/northstar/pkg/backend"
	"github.com/mulgadc/northstar/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// installBody parses body as the zone file of zone and installs it in db.
func installBody(t *testing.T, db *config.Config, zone, body string) config.ZoneVersion {
	t.Helper()
	path := filepath.Join(t.TempDir(), zone+".toml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	cand, err := config.ReadZone(path, time.Now(), nil)
	require.NoError(t, err)
	cand.Domain.ETag = zone + "-etag"
	v, err := db.InstallZone(cand)
	require.NoError(t, err)
	return v
}

const (
	parentBody = "version = 1.0\n[domain]\ndomain = \"test\"\n" +
		"[[records]]\ndomain = \"web.pilot.\"\naddress = \"10.8.0.1\"\n" +
		"[[records]]\ndomain = \"\"\ntype = 15\npreference = 10\naddress = \"web.pilot.test.\"\n"
	pilotBody = "version = 1.0\n[domain]\ndomain = \"pilot.test\"\nfence = 1\n" +
		"[[records]]\ndomain = \"web.\"\naddress = \"10.9.0.1\"\n"
)

func newProtectedDB(t *testing.T) *config.Config {
	t.Helper()
	db := &config.Config{Records: map[config.DomainLookup][]config.Records{}, Domain: map[string]config.Domain{}}
	installBody(t, db, "test", parentBody)
	return db
}

func askHandler(h *backend.Handler, name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	w := &fakeResponseWriter{}
	h.ServeDNS(w, m)
	return w.msg
}

func addrs(rrs []dns.RR) []string {
	var out []string
	for _, rr := range rrs {
		if a, ok := rr.(*dns.A); ok {
			out = append(out, a.A.String())
		}
	}
	return out
}

// A protected zone evicted after the query chose it gives no records, not the
// records of the parent zone for the same name.
func TestProtectedApex_EvictedAfterZoneChoice(t *testing.T) {
	db := newProtectedDB(t)
	served := installBody(t, db, "pilot.test", pilotBody)
	require.NoError(t, db.Protect("pilot.test", served))
	h := backend.NewHandler(db, backend.NewUpstream(nil), backend.NewRecursionPolicy(false, nil))

	var once sync.Once
	backend.SetAfterResolve(h, func() {
		once.Do(func() {
			require.NoError(t, db.Protect("pilot.test", config.ZoneVersion{Fence: 2, ETag: "new"}))
		})
	})
	r := askHandler(h, "web.pilot.test", dns.TypeA)
	assert.Empty(t, addrs(r.Answer), "neither the evicted nor the parent address is answered")
	_, ok := db.Served("pilot.test")
	assert.False(t, ok)

	r = askHandler(h, "web.pilot.test", dns.TypeA)
	assert.Equal(t, dns.RcodeServerFailure, r.Rcode, "the next query sees the held apex")
	assert.Empty(t, r.Answer)
}

// Glue for a name under a protected zone comes only from the zone that owns
// the name, and a held zone gives none.
func TestProtectedApex_GlueIsScoped(t *testing.T) {
	db := newProtectedDB(t)
	h := backend.NewHandler(db, backend.NewUpstream(nil), backend.NewRecursionPolicy(false, nil))

	r := askHandler(h, "test", dns.TypeMX)
	require.Len(t, r.Answer, 1)
	assert.Equal(t, []string{"10.8.0.1"}, addrs(r.Extra), "an unguarded name keeps every glue record")

	require.NoError(t, db.Hold("pilot.test"))
	r = askHandler(h, "test", dns.TypeMX)
	require.Len(t, r.Answer, 1, "the parent zone still answers its own name")
	assert.Empty(t, addrs(r.Extra), "no glue under a held zone")

	require.NoError(t, db.Protect("pilot.test", config.ZoneVersion{Fence: 1, ETag: "pilot.test-etag"}))
	installBody(t, db, "pilot.test", pilotBody)
	r = askHandler(h, "test", dns.TypeMX)
	assert.Equal(t, []string{"10.9.0.1"}, addrs(r.Extra), "glue comes from the accepted zone only")

	for _, rr := range r.Extra {
		if a, ok := rr.(*dns.A); ok {
			assert.False(t, a.A.Equal(net.ParseIP("10.8.0.1")))
		}
	}
}

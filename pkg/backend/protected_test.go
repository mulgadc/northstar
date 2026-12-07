package backend_test

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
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

// sentWriter keeps every reply written, so a test sees a reply that was sent
// and then followed by another.
type sentWriter struct {
	fakeResponseWriter

	sent []*dns.Msg
}

func (s *sentWriter) WriteMsg(m *dns.Msg) error { s.sent = append(s.sent, m); return nil }

func askHandler(t *testing.T, h *backend.Handler, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	w := &sentWriter{}
	h.ServeDNS(w, m)
	require.Len(t, w.sent, 1, "exactly one reply is sent")
	return w.sent[0]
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
	r := askHandler(t, h, "web.pilot.test", dns.TypeA)
	assert.Empty(t, addrs(r.Answer), "neither the evicted nor the parent address is answered")
	_, ok := db.Served("pilot.test")
	assert.False(t, ok)

	r = askHandler(t, h, "web.pilot.test", dns.TypeA)
	assert.Equal(t, dns.RcodeServerFailure, r.Rcode, "the next query sees the held apex")
	assert.Empty(t, r.Answer)
}

// Glue for a name under a protected zone comes only from the zone that owns
// the name, and a held zone gives none.
func TestProtectedApex_GlueIsScoped(t *testing.T) {
	db := newProtectedDB(t)
	h := backend.NewHandler(db, backend.NewUpstream(nil), backend.NewRecursionPolicy(false, nil))

	r := askHandler(t, h, "test", dns.TypeMX)
	require.Len(t, r.Answer, 1)
	assert.Equal(t, []string{"10.8.0.1"}, addrs(r.Extra), "an unguarded name keeps every glue record")

	require.NoError(t, db.Hold("pilot.test"))
	r = askHandler(t, h, "test", dns.TypeMX)
	require.Len(t, r.Answer, 1, "the parent zone still answers its own name")
	assert.Empty(t, addrs(r.Extra), "no glue under a held zone")

	require.NoError(t, db.Protect("pilot.test", config.ZoneVersion{Fence: 1, ETag: "pilot.test-etag"}))
	installBody(t, db, "pilot.test", pilotBody)
	r = askHandler(t, h, "test", dns.TypeMX)
	assert.Equal(t, []string{"10.9.0.1"}, addrs(r.Extra), "glue comes from the accepted zone only")

	for _, rr := range r.Extra {
		if a, ok := rr.(*dns.A); ok {
			assert.False(t, a.A.Equal(net.ParseIP("10.8.0.1")))
		}
	}
}

// A reply built from a protected zone that changes before the reply is sent
// is built again from the new version, for answers and for glue alike.
func TestProtectedApex_PreparedReplyIsRebuilt(t *testing.T) {
	v2 := strings.Replace(pilotBody, "fence = 1\n[[records]]\ndomain = \"web.\"\naddress = \"10.9.0.1\"\n", "fence = 2\n", 1)
	v3 := strings.Replace(pilotBody, "fence = 1", "fence = 3", 1)
	v3 = strings.Replace(v3, "10.9.0.1", "10.9.0.3", 1)
	for _, tc := range []struct {
		name   string
		qname  string
		qtype  uint16
		next   string
		answer []string
		extra  []string
	}{
		{"withdrawn answer", "web.pilot.test", dns.TypeA, v2, nil, nil},
		{"changed glue", "test", dns.TypeMX, v3, nil, []string{"10.9.0.3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newProtectedDB(t)
			served := installBody(t, db, "pilot.test", pilotBody)
			require.NoError(t, db.Protect("pilot.test", served))
			h := backend.NewHandler(db, backend.NewUpstream(nil), backend.NewRecursionPolicy(false, nil))
			builds := 0
			backend.SetBeforeSend(h, func() {
				if builds++; builds == 1 {
					installBody(t, db, "pilot.test", tc.next)
				}
			})
			r := askHandler(t, h, tc.qname, tc.qtype)
			assert.Equal(t, 2, builds, "the prepared reply was discarded and built again")
			assert.Equal(t, tc.answer, addrs(r.Answer))
			assert.Equal(t, tc.extra, addrs(r.Extra))
		})
	}
}

// A protected zone that changes before every send gives SERVFAIL after a
// bounded number of builds, never a reply from a replaced version.
func TestProtectedApex_ChangingZoneGivesServfail(t *testing.T) {
	db := newProtectedDB(t)
	served := installBody(t, db, "pilot.test", pilotBody)
	require.NoError(t, db.Protect("pilot.test", served))
	h := backend.NewHandler(db, backend.NewUpstream(nil), backend.NewRecursionPolicy(false, nil))
	fence := uint64(1)
	backend.SetBeforeSend(h, func() {
		fence++
		installBody(t, db, "pilot.test", strings.Replace(pilotBody, "fence = 1", fmt.Sprintf("fence = %d", fence), 1))
	})
	r := askHandler(t, h, "web.pilot.test", dns.TypeA)
	assert.Equal(t, dns.RcodeServerFailure, r.Rcode)
	assert.Empty(t, r.Answer)
	assert.Equal(t, uint64(4), fence, "three builds, then SERVFAIL")
}

// A reply from an unprotected zone is sent as built, even if the zone changes
// in between, as before.
func TestUnprotectedZone_SentAsBuilt(t *testing.T) {
	db := newProtectedDB(t)
	h := backend.NewHandler(db, backend.NewUpstream(nil), backend.NewRecursionPolicy(false, nil))
	builds := 0
	backend.SetBeforeSend(h, func() {
		builds++
		installBody(t, db, "test", strings.Replace(parentBody, "10.8.0.1", "10.8.0.2", 1))
	})
	r := askHandler(t, h, "web.pilot.test", dns.TypeA)
	assert.Equal(t, 1, builds)
	assert.Equal(t, []string{"10.8.0.1"}, addrs(r.Answer))
}

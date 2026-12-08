package server_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/mulgadc/northstar/pkg/config"
	"github.com/mulgadc/northstar/pkg/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// zoneStore serves ListObjectsV2 and GetObject for objects that can change.
type zoneStore struct {
	mu      sync.Mutex
	objects map[string]string
}

func (s *zoneStore) set(key, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if body == "" {
		delete(s.objects, key)
		return
	}
	s.objects[key] = body
}

func newZoneStore(t *testing.T, objects map[string]string) (*zoneStore, *httptest.Server) {
	t.Helper()
	s := &zoneStore{objects: objects}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.URL.Query().Get("list-type") == "2" {
			keys := make([]string, 0, len(s.objects))
			for k := range s.objects {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var b strings.Builder
			b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>northstar</Name>`)
			for _, k := range keys {
				fmt.Fprintf(&b, "<Contents><Key>%s</Key><LastModified>2022-05-27T07:32:00.000Z</LastModified><ETag>&quot;%s&quot;</ETag><Size>%d</Size></Contents>",
					k, fakeETag(s.objects[k]), len(s.objects[k]))
			}
			b.WriteString("<IsTruncated>false</IsTruncated></ListBucketResult>")
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(b.String()))
			return
		}
		body, ok := s.objects[strings.TrimPrefix(r.URL.Path, "/northstar/")]
		if !ok {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchKey</Code><Message>missing</Message></Error>`)
			return
		}
		w.Header().Set("ETag", strconv.Quote(fakeETag(body)))
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return s, srv
}

// countingUpstream answers every A query with 192.0.2.99 and counts the queries.
func countingUpstream(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		n.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.99")}}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String(), &n
}

func pilotZone(fence uint64, web string) string {
	body := fmt.Sprintf("version = 1.0\n[domain]\ndomain = \"pilot.test\"\nfence = %d\n[[records]]\ndomain = \"\"\naddress = \"10.0.0.1\"\n", fence)
	if web != "" {
		body += fmt.Sprintf("[[records]]\ndomain = \"web.\"\naddress = %q\n", web)
	}
	return body
}

func query(t *testing.T, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m := dns.Msg{}
	m.SetQuestion(dns.Fqdn(name), qtype)
	r, _, err := (&dns.Client{}).Exchange(&m, addr)
	require.NoError(t, err)
	return r
}

// A new server given the recorded floor never answers from the older stored
// body, not from a parent zone and not through an upstream resolver. Once the
// floor version is stored it serves it, and a later stale read, full reload or
// missing object does not displace it.
func TestProtectedApex_FreshServerHonoursTheFloor(t *testing.T) {
	old, current := pilotZone(1, "10.9.0.1"), pilotZone(2, "")
	st, s3srv := newZoneStore(t, map[string]string{
		"pilot.test.toml": old,
		"test.toml":       "version = 1.0\n[domain]\ndomain = \"test\"\n[[records]]\ndomain = \"web.pilot.\"\naddress = \"10.8.0.1\"\n",
		"other.test.toml": "version = 1.0\n[domain]\ndomain = \"other.test\"\n[[records]]\ndomain = \"\"\naddress = \"10.7.0.1\"\n",
	})
	upstream, asked := countingUpstream(t)
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	srv, err := server.NewServer(config.ServerConfig{
		Listen:       addr,
		SyncInterval: 3600,
		S3:           config.S3Config{Endpoint: s3srv.URL, Region: "us-east-1", Bucket: "northstar", AccessKey: "AKIATEST", SecretKey: "secret"},
		Upstream:     config.UpstreamConfig{Nameservers: []string{upstream}, AllowRecursion: true},
	})
	require.NoError(t, err)
	floor := config.ZoneVersion{Fence: 2, ETag: fakeETag(current)}
	require.NoError(t, srv.Protect("pilot.test", floor))
	require.NoError(t, srv.Start(context.Background()))
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	for _, q := range []struct {
		name  string
		qtype uint16
	}{{"web.pilot.test", dns.TypeA}, {"pilot.test", dns.TypeA}, {"pilot.test", dns.TypeSOA}} {
		r := query(t, addr, q.name, q.qtype)
		assert.Equal(t, dns.RcodeServerFailure, r.Rcode, "%s %d", q.name, q.qtype)
		assert.Empty(t, r.Answer, "%s %d", q.name, q.qtype)
		assert.False(t, r.Authoritative)
	}
	assert.Zero(t, asked.Load(), "a held apex is not forwarded")

	r := query(t, addr, "other.test", dns.TypeA)
	require.Len(t, r.Answer, 1, "other zones are served")
	assert.True(t, r.Authoritative)
	r = query(t, addr, "elsewhere.example", dns.TypeA)
	require.Len(t, r.Answer, 1)
	assert.Equal(t, int32(1), asked.Load(), "names outside every zone are still forwarded")

	served, err := srv.ReloadZoneServed("pilot.test")
	require.ErrorIs(t, err, config.ErrZoneRefused)
	assert.Equal(t, config.ZoneVersion{}, served, "nothing is served below the floor")

	st.set("pilot.test.toml", current)
	served, err = srv.ReloadZoneServed("pilot.test")
	require.NoError(t, err)
	assert.Equal(t, floor, served)
	r = query(t, addr, "web.pilot.test", dns.TypeA)
	assert.Empty(t, r.Answer, "the withdrawn name is absent")
	assert.True(t, r.Authoritative)
	r = query(t, addr, "pilot.test", dns.TypeA)
	require.Len(t, r.Answer, 1)

	for name, body := range map[string]string{"stale read": old, "missing object": ""} {
		st.set("pilot.test.toml", body)
		served, err = srv.ReloadZoneServed("pilot.test")
		require.ErrorIs(t, err, config.ErrZoneRefused, name)
		assert.Equal(t, floor, served, name)
		require.NoError(t, srv.Reload(), name)
		r = query(t, addr, "web.pilot.test", dns.TypeA)
		assert.Empty(t, r.Answer, name)
		assert.True(t, r.Authoritative, name)
	}
	assert.Equal(t, int32(1), asked.Load())

	etag, err := srv.ReloadZoneVersion("pilot.test")
	require.ErrorIs(t, err, config.ErrZoneRefused)
	assert.Equal(t, floor.ETag, etag, "the version call reports what is served")
}

// Without Protect a reload installs whatever the store holds, as before.
func TestReloadZoneServed_UnprotectedFollowsTheStore(t *testing.T) {
	st, s3srv := newZoneStore(t, map[string]string{"pilot.test.toml": pilotZone(2, "")})
	srv, err := server.NewServer(config.ServerConfig{
		Listen:       fmt.Sprintf("127.0.0.1:%d", freePort(t)),
		SyncInterval: 3600,
		S3:           config.S3Config{Endpoint: s3srv.URL, Region: "us-east-1", Bucket: "northstar", AccessKey: "AKIATEST", SecretKey: "secret"},
	})
	require.NoError(t, err)
	_, err = srv.ReloadZoneServed("pilot.test")
	require.NoError(t, err)

	old := pilotZone(1, "10.9.0.1")
	st.set("pilot.test.toml", old)
	served, err := srv.ReloadZoneServed("pilot.test")
	require.NoError(t, err)
	assert.Equal(t, config.ZoneVersion{Fence: 1, ETag: fakeETag(old)}, served)

	st.set("pilot.test.toml", "")
	served, err = srv.ReloadZoneServed("pilot.test")
	require.NoError(t, err)
	assert.Equal(t, config.ZoneVersion{}, served)
}

// A body at the object of one zone that declares another zone, or that does
// not parse, changes no zone and reports what the requested zone serves.
func TestReloadZoneServed_WrongApexChangesNothing(t *testing.T) {
	current := pilotZone(2, "10.9.0.1")
	other := "version = 1.0\n[domain]\ndomain = \"other.test\"\nfence = 1\n[[records]]\ndomain = \"\"\naddress = \"10.7.0.1\"\n"
	pilot := config.ZoneVersion{Fence: 2, ETag: fakeETag(current)}

	for _, protect := range []bool{false, true} {
		st, s3srv := newZoneStore(t, map[string]string{"pilot.test.toml": current, "other.test.toml": other})
		addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
		srv, err := server.NewServer(config.ServerConfig{
			Listen:       addr,
			SyncInterval: 3600,
			S3:           config.S3Config{Endpoint: s3srv.URL, Region: "us-east-1", Bucket: "northstar", AccessKey: "AKIATEST", SecretKey: "secret"},
		})
		require.NoError(t, err)
		if protect {
			require.NoError(t, srv.Protect("pilot.test", pilot))
		}
		require.NoError(t, srv.Start(context.Background()))
		t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
		for name, body := range map[string]string{
			"wrong apex": strings.NewReplacer("fence = 1", "fence = 9", "10.7.0.1", "10.6.0.1").Replace(other),
			"no apex":    "version = 1.0\n[domain]\nfence = 9\n",
			"malformed":  "version = 1.0\n[domain\n",
		} {
			st.set("pilot.test.toml", body)
			served, err := srv.ReloadZoneServed("pilot.test")
			require.Error(t, err, "%s protect=%v", name, protect)
			assert.Equal(t, pilot, served, "%s protect=%v", name, protect)
			assert.Equal(t, []string{"10.9.0.1"}, answerAddrs(query(t, addr, "web.pilot.test", dns.TypeA)), name)
			assert.Equal(t, []string{"10.7.0.1"}, answerAddrs(query(t, addr, "other.test", dns.TypeA)), "%s: the other zone is unchanged", name)
		}
	}
}

func answerAddrs(r *dns.Msg) []string {
	var out []string
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok {
			out = append(out, a.A.String())
		}
	}
	return out
}

// With the floor not yet known, a held apex serves no stored body, even a
// fenced one. Once the floor is supplied, the matching body loads.
func TestProtectedApex_HeldUntilTheFloorIsKnown(t *testing.T) {
	stale, current := pilotZone(1, "10.9.0.1"), pilotZone(2, "")
	st, s3srv := newZoneStore(t, map[string]string{
		"pilot.test.toml": stale,
		"other.test.toml": "version = 1.0\n[domain]\ndomain = \"other.test\"\n[[records]]\ndomain = \"\"\naddress = \"10.7.0.1\"\n",
	})
	upstream, asked := countingUpstream(t)
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	srv, err := server.NewServer(config.ServerConfig{
		Listen:       addr,
		SyncInterval: 3600,
		S3:           config.S3Config{Endpoint: s3srv.URL, Region: "us-east-1", Bucket: "northstar", AccessKey: "AKIATEST", SecretKey: "secret"},
		Upstream:     config.UpstreamConfig{Nameservers: []string{upstream}, AllowRecursion: true},
	})
	require.NoError(t, err)
	require.NoError(t, srv.Hold("pilot.test"))
	require.NoError(t, srv.Start(context.Background()))
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	for _, body := range []string{stale, current} {
		st.set("pilot.test.toml", body)
		require.NoError(t, srv.Reload())
		served, err := srv.ReloadZoneServed("pilot.test")
		require.ErrorIs(t, err, config.ErrZoneRefused)
		assert.Equal(t, config.ZoneVersion{}, served)
		r := query(t, addr, "web.pilot.test", dns.TypeA)
		assert.Equal(t, dns.RcodeServerFailure, r.Rcode)
		assert.Empty(t, r.Answer)
	}
	assert.Zero(t, asked.Load(), "a held apex is not forwarded")
	assert.Equal(t, []string{"10.7.0.1"}, answerAddrs(query(t, addr, "other.test", dns.TypeA)), "other zones are served")

	floor := config.ZoneVersion{Fence: 2, ETag: fakeETag(current)}
	require.NoError(t, srv.Protect("pilot.test", floor))
	st.set("pilot.test.toml", stale)
	_, err = srv.ReloadZoneServed("pilot.test")
	require.ErrorIs(t, err, config.ErrZoneRefused, "the known floor refuses the stale body")

	st.set("pilot.test.toml", current)
	served, err := srv.ReloadZoneServed("pilot.test")
	require.NoError(t, err)
	assert.Equal(t, floor, served)
	r := query(t, addr, "pilot.test", dns.TypeA)
	assert.Equal(t, []string{"10.0.0.1"}, answerAddrs(r))
	r = query(t, addr, "web.pilot.test", dns.TypeA)
	assert.Empty(t, r.Answer)
	assert.True(t, r.Authoritative)
}

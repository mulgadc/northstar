package config

import (
	"context"
	"crypto/md5"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const apex = "pilot.test"

// store is a path-style S3 endpoint whose objects can change between calls.
// get, when set, chooses the body one GetObject returns, as a lagging replica
// or a held fetch does.
type store struct {
	mu      sync.Mutex
	objects map[string]string
	get     func(key, current string) (string, bool)
}

func etagOf(body string) string { return fmt.Sprintf("%x", md5.Sum([]byte(body))) }

func (s *store) put(key, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects[key] = body
}

func (s *store) remove(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.objects, key)
}

func newStore(t *testing.T, objects map[string]string) (*store, *S3Config) {
	t.Helper()
	s := &store{objects: objects}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		keys := slices.Sorted(maps.Keys(s.objects))
		snapshot := maps.Clone(s.objects)
		get := s.get
		s.mu.Unlock()

		if r.URL.Query().Get("list-type") == "2" {
			var b strings.Builder
			b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>zones</Name>`)
			for _, k := range keys {
				fmt.Fprintf(&b, "<Contents><Key>%s</Key><LastModified>2022-05-27T07:32:00.000Z</LastModified><ETag>&quot;%s&quot;</ETag><Size>%d</Size></Contents>",
					k, etagOf(snapshot[k]), len(snapshot[k]))
			}
			b.WriteString("<IsTruncated>false</IsTruncated></ListBucketResult>")
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(b.String()))
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/zones/")
		body, ok := snapshot[key]
		if get != nil {
			body, ok = get(key, body)
		}
		if !ok {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchKey</Code><Message>missing</Message></Error>`)
			return
		}
		w.Header().Set("ETag", strconv.Quote(etagOf(body)))
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return s, &S3Config{Endpoint: srv.URL, Region: "us-east-1", Bucket: "zones", AccessKey: "AKIATEST", SecretKey: "secret"}
}

// apexBody is a fenced apex zone; web is its A record, or none when empty.
func apexBody(fence uint64, web string) string {
	cfg := NewZoneConfig(BaseZoneSeed{Domain: apex, Nameservers: []NameserverSeed{{Host: "ns1", IP: "10.0.0.1"}}})
	cfg.Domain.Modified = time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	cfg.Domain.Fence = fence
	if web != "" {
		cfg.UpsertRecord("web.", TypeA, ClassIN, web, 60)
	}
	body, err := RenderZone(cfg)
	if err != nil {
		panic(err)
	}
	return string(body)
}

func webAddrs(db *Config) []string {
	var out []string
	for _, r := range db.ZoneRecords(apex, DomainLookup{Domain: "web." + apex + ".", Type: TypeA, Class: ClassIN}) {
		out = append(out, r.Address)
	}
	return out
}

func reload(t *testing.T, db *Config, cfg *S3Config) (ZoneVersion, error) {
	t.Helper()
	cand, err := ReadZone("s3://zones/"+apex+".toml", time.Now(), cfg)
	require.NoError(t, err)
	return db.InstallZone(cand)
}

// A poll that fetched the zone before the withdrawal and installs it after
// the newer reload is refused, so the withdrawn answer does not return.
func TestProtectedApex_HeldPollCannotInstallTheOldAnswer(t *testing.T) {
	v1, v2 := apexBody(1, "10.9.0.1"), apexBody(2, "")
	st, cfg := newStore(t, map[string]string{apex + ".toml": v1})
	db := newConfigDB()
	require.NoError(t, db.Protect(apex, ZoneVersion{}))
	_, err := reload(t, db, cfg)
	require.NoError(t, err)
	require.Equal(t, []string{"10.9.0.1"}, webAddrs(db))

	st.put(apex+".toml", v2)
	fetched, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	st.mu.Lock()
	st.get = func(_, current string) (string, bool) {
		held := false
		once.Do(func() { held = true })
		if !held {
			return current, true
		}
		close(fetched)
		<-release
		return v1, true
	}
	st.mu.Unlock()

	polled := make(chan error, 1)
	go func() { polled <- db.syncS3(context.Background(), newS3Client(cfg), "s3://zones", cfg) }()
	<-fetched

	served, err := reload(t, db, cfg)
	require.NoError(t, err)
	assert.Equal(t, ZoneVersion{Fence: 2, ETag: etagOf(v2)}, served)
	assert.Empty(t, webAddrs(db), "the reload withdraws the name")

	close(release)
	require.NoError(t, <-polled)
	served, ok := db.Served(apex)
	require.True(t, ok)
	assert.Equal(t, ZoneVersion{Fence: 2, ETag: etagOf(v2)}, served, "the held poll installs nothing")
	assert.Empty(t, webAddrs(db), "the old answer stays absent")
}

// After the withdrawal, a lagging read, a missing object, a listing without
// the zone and another body at the same fence all leave the zone as served.
func TestProtectedApex_LaterStaleReadsAreHarmless(t *testing.T) {
	v1, v2 := apexBody(1, "10.9.0.1"), apexBody(2, "")
	st, cfg := newStore(t, map[string]string{apex + ".toml": v2, "other.test.toml": otherBody("10.7.0.1")})
	db := newConfigDB()
	require.NoError(t, db.Protect(apex, ZoneVersion{}))
	_, err := reload(t, db, cfg)
	require.NoError(t, err)
	want := ZoneVersion{Fence: 2, ETag: etagOf(v2)}

	t.Run("lagging read", func(t *testing.T) {
		st.put(apex+".toml", v1)
		served, err := reload(t, db, cfg)
		require.ErrorIs(t, err, ErrZoneRefused)
		assert.Equal(t, want, served)
		require.NoError(t, db.syncS3(context.Background(), newS3Client(cfg), "s3://zones", cfg))
		assert.Empty(t, webAddrs(db))
	})
	t.Run("same fence, other body", func(t *testing.T) {
		st.put(apex+".toml", strings.Replace(v2, "10.0.0.1", "10.0.0.2", 1))
		served, err := reload(t, db, cfg)
		require.ErrorIs(t, err, ErrZoneRefused)
		assert.Equal(t, want, served)
	})
	t.Run("missing object and listing", func(t *testing.T) {
		st.remove(apex + ".toml")
		served, err := db.RemoveZone(apex)
		require.ErrorIs(t, err, ErrZoneRefused)
		assert.Equal(t, want, served)
		require.NoError(t, db.syncS3(context.Background(), newS3Client(cfg), "s3://zones", cfg))
		served, ok := db.Served(apex)
		require.True(t, ok, "a listing without the zone does not purge it")
		assert.Equal(t, want, served)
	})
	t.Run("full load", func(t *testing.T) {
		st.put(apex+".toml", v1)
		fresh, err := ReadZoneFiles("s3://zones", cfg)
		require.NoError(t, err)
		db.ReplaceAll(fresh)
		served, ok := db.Served(apex)
		require.True(t, ok)
		assert.Equal(t, want, served)
		assert.Empty(t, webAddrs(db))
		_, ok = db.Served("other.test")
		assert.True(t, ok, "other zones load as before")
	})
	t.Run("newer version", func(t *testing.T) {
		v3 := apexBody(3, "10.9.0.3")
		st.put(apex+".toml", v3)
		served, err := reload(t, db, cfg)
		require.NoError(t, err)
		assert.Equal(t, ZoneVersion{Fence: 3, ETag: etagOf(v3)}, served)
		assert.Equal(t, []string{"10.9.0.3"}, webAddrs(db))
	})
}

func otherBody(addr string) string {
	return fmt.Sprintf("version = 1.0\n[domain]\ndomain = \"other.test\"\n[[records]]\ndomain = \"\"\naddress = %q\n", addr)
}

// A floor above the served version stops serving it; the floor never falls,
// and another ETag at its fence is refused.
func TestProtect_Floor(t *testing.T) {
	v2, v3 := apexBody(2, "10.9.0.2"), apexBody(3, "")
	_, cfg := newStore(t, map[string]string{apex + ".toml": v2})
	db := newConfigDB()
	_, err := reload(t, db, cfg)
	require.NoError(t, err)
	assert.False(t, db.Held("web."+apex+"."))

	floor := ZoneVersion{Fence: 3, ETag: `"` + etagOf(v3) + `"`}
	require.NoError(t, db.Protect(apex, floor))
	_, ok := db.Served(apex)
	assert.False(t, ok, "the version below the floor is not served")
	assert.Empty(t, webAddrs(db))
	assert.True(t, db.Held("web."+apex+"."))
	assert.True(t, db.Held(apex+"."))
	assert.False(t, db.Held("other.test."))

	require.NoError(t, db.Protect(apex, ZoneVersion{Fence: 1}), "a lower floor is ignored")
	require.Error(t, db.Protect(apex, ZoneVersion{Fence: 3, ETag: "other"}))
	_, err = reload(t, db, cfg)
	require.ErrorIs(t, err, ErrZoneRefused, "the floor stays at 3")

	other := NewZoneConfig(BaseZoneSeed{Domain: apex})
	other.Domain.Fence, other.Domain.ETag = 3, "other"
	_, err = db.InstallZone(other)
	require.ErrorIs(t, err, ErrZoneRefused, "another body at the floor fence is refused")

	db.AddZone(other)
	_, ok = db.Served(apex)
	assert.False(t, ok, "AddZone takes the guard")

	cand, err := ReadZone("s3://zones/"+apex+".toml", time.Now(), withBody(t, v3))
	require.NoError(t, err)
	served, err := db.InstallZone(cand)
	require.NoError(t, err)
	assert.Equal(t, ZoneVersion{Fence: 3, ETag: etagOf(v3)}, served)
	assert.False(t, db.Held("web."+apex+"."))
}

func withBody(t *testing.T, body string) *S3Config {
	t.Helper()
	_, cfg := newStore(t, map[string]string{apex + ".toml": body})
	return cfg
}

// A closer loaded zone answers for its names; a held apex holds only its own.
func TestProtect_HeldStopsAtACloserZone(t *testing.T) {
	db := newConfigDB()
	require.NoError(t, db.Protect(apex, ZoneVersion{Fence: 1}))
	loadZone(db, BaseZoneSeed{Domain: "sub." + apex, Nameservers: []NameserverSeed{{Host: "ns1", IP: "10.0.0.3"}}})
	loadZone(db, BaseZoneSeed{Domain: "test"})
	assert.False(t, db.Held("www.sub."+apex+"."))
	assert.True(t, db.Held("www."+apex+"."), "a loaded parent zone does not answer for the held apex")
	assert.False(t, db.Held("www.test."))

	zone, auth, held := db.Resolve("www.sub." + apex + ".")
	assert.Equal(t, []any{"sub." + apex, true, false}, []any{zone, auth, held})
	zone, auth, held = db.Resolve("www." + apex + ".")
	assert.Equal(t, []any{"", false, true}, []any{zone, auth, held})
	assert.Len(t, db.Glue("ns1.sub."+apex+".", TypeA, ClassIN), 1, "the closer zone gives its own glue")
}

// Hold refuses every version until Protect supplies a floor, and keeps a floor
// that was already known.
func TestHold_UntilTheFloorIsKnown(t *testing.T) {
	v2, v3 := apexBody(2, "10.9.0.2"), apexBody(3, "")
	st, cfg := newStore(t, map[string]string{apex + ".toml": v3})
	db := newConfigDB()
	_, err := reload(t, db, cfg)
	require.NoError(t, err)

	require.NoError(t, db.Hold(apex))
	_, ok := db.Served(apex)
	assert.False(t, ok, "Hold stops serving the zone")
	assert.True(t, db.Held("web."+apex+"."))
	for _, body := range []string{v2, v3} {
		st.put(apex+".toml", body)
		_, err = reload(t, db, cfg)
		require.ErrorIs(t, err, ErrZoneRefused)
		_, err = db.RemoveZone(apex)
		require.ErrorIs(t, err, ErrZoneRefused)
	}

	require.NoError(t, db.Protect(apex, ZoneVersion{Fence: 3, ETag: etagOf(v3)}))
	require.NoError(t, db.Hold(apex))
	require.NoError(t, db.Protect(apex, ZoneVersion{Fence: 2, ETag: etagOf(v2)}), "a lower floor is ignored")
	st.put(apex+".toml", v2)
	_, err = reload(t, db, cfg)
	require.ErrorIs(t, err, ErrZoneRefused, "the known floor survives Hold")
	st.put(apex+".toml", v3)
	served, err := reload(t, db, cfg)
	require.NoError(t, err)
	assert.Equal(t, ZoneVersion{Fence: 3, ETag: etagOf(v3)}, served)
	assert.False(t, db.Held("web."+apex+"."))

	require.NoError(t, db.Hold("other.test"))
	require.NoError(t, db.Protect("other.test", ZoneVersion{ETag: "first"}), "a hold alone sets no floor to conflict with")
}

// With no protected zone, the zone database behaves as before: any version
// replaces the zone, and deletion removes it.
func TestUnprotectedZones_Unchanged(t *testing.T) {
	v1, v2 := apexBody(1, "10.9.0.1"), apexBody(2, "")
	st, cfg := newStore(t, map[string]string{apex + ".toml": v2})
	db := newConfigDB()
	_, err := reload(t, db, cfg)
	require.NoError(t, err)
	st.put(apex+".toml", v1)
	served, err := reload(t, db, cfg)
	require.NoError(t, err)
	assert.Equal(t, ZoneVersion{Fence: 1, ETag: etagOf(v1)}, served)
	assert.Equal(t, []string{"10.9.0.1"}, webAddrs(db))
	assert.False(t, db.Held("web."+apex+"."))

	st.remove(apex + ".toml")
	require.NoError(t, db.syncS3(context.Background(), newS3Client(cfg), "s3://zones", cfg))
	_, ok := db.Served(apex)
	assert.False(t, ok, "the poll purges a zone gone from the bucket")

	st.put(apex+".toml", v2)
	fresh, err := ReadZoneFiles("s3://zones", cfg)
	require.NoError(t, err)
	db.ReplaceAll(fresh)
	served, ok = db.Served(apex)
	require.True(t, ok)
	assert.Equal(t, uint64(2), served.Fence)
}

// RenderZone keeps a fence through a raw read and writes none for zero.
func TestRenderZone_Fence(t *testing.T) {
	body := apexBody(7, "")
	assert.Contains(t, body, "\nfence = 7\n")
	_, cfg := newStore(t, map[string]string{apex + ".toml": body})
	raw, ok, err := ReadZoneRaw(cfg, apex)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, uint64(7), raw.Domain.Fence)
	again, err := RenderZone(raw)
	require.NoError(t, err)
	assert.Equal(t, body, string(again))
	assert.NotContains(t, apexBody(0, ""), "fence")
}

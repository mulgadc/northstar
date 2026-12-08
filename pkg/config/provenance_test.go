package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// aliasBody is a stale apex body with web and a name only it has, old.
func aliasBody() string {
	cfg := NewZoneConfig(BaseZoneSeed{Domain: apex, Nameservers: []NameserverSeed{{Host: "ns1", IP: "10.0.0.1"}}})
	cfg.Domain.Fence = 1
	cfg.UpsertRecord("web.", TypeA, ClassIN, "10.9.0.1", 60)
	cfg.UpsertRecord("old.", TypeA, ClassIN, "10.9.0.9", 60)
	body, err := RenderZone(cfg)
	if err != nil {
		panic(err)
	}
	return string(body)
}

// An unguarded load that merged an alias with the exact key, which supplies the
// floor's version, is not trusted by the first Protect: the apex stops being
// served, every alias record goes, and only an exact-key load serves it again.
func TestProtectedApex_PreloadedAliasIsNotTrusted(t *testing.T) {
	alias, current := aliasBody(), apexBody(2, "")
	floor := ZoneVersion{Fence: 2, ETag: etagOf(current)}
	for _, exactMissing := range []bool{true, false} {
		t.Run(map[bool]string{true: "exact key missing", false: "exact key current"}[exactMissing], func(t *testing.T) {
			st, cfg := newStore(t, map[string]string{
				"Pilot.test.toml": alias,
				apex + ".toml":    current,
				"other.test.toml": otherBody("10.7.0.1"),
			})
			db := newConfigDB()
			require.NoError(t, db.ReloadAll("s3://zones", cfg))
			served, _ := db.Served(apex)
			require.Equal(t, floor, served, "the merged apex carries the exact key's version")
			require.NotEmpty(t, webAddrs(db), "the merged apex has the alias records")

			require.NoError(t, db.Protect(apex, floor))
			_, ok := db.Served(apex)
			assert.False(t, ok, "a merged apex is not served after the first Protect")
			assert.Empty(t, webAddrs(db))
			assert.Empty(t, db.ZoneRecords(apex, DomainLookup{Domain: "old." + apex + ".", Type: TypeA, Class: ClassIN}),
				"a key only the alias had is dropped too")

			if exactMissing {
				st.remove(apex + ".toml")
				require.NoError(t, db.ReloadAll("s3://zones", cfg))
				_, ok = db.Served(apex)
				assert.False(t, ok)
				assert.True(t, db.Held("web."+apex+"."))
				st.put(apex+".toml", current)
			}
			require.NoError(t, db.ReloadAll("s3://zones", cfg))
			served, ok = db.Served(apex)
			assert.True(t, ok)
			assert.Equal(t, floor, served)
			assert.Empty(t, webAddrs(db), "only the exact key's records are served")
			_, ok = db.Served("other.test")
			assert.True(t, ok, "another zone is not affected")
		})
	}
}

// A body read alone from another key is not trusted either, from S3 or disk.
func TestProtectedApex_PreloadedLoneAliasIsNotTrusted(t *testing.T) {
	body := apexBody(2, "10.9.0.1")
	_, cfg := newStore(t, map[string]string{"archive/" + apex + ".toml": body})
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Pilot.test.toml"), []byte(body), 0o600))
	for name, load := range map[string]func(*Config) error{
		"s3":   func(db *Config) error { return db.ReloadAll("s3://zones", cfg) },
		"disk": func(db *Config) error { return db.ReloadAll(dir, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			db := newConfigDB()
			require.NoError(t, load(db))
			served, ok := db.Served(apex)
			require.True(t, ok)
			require.NoError(t, db.Protect(apex, served))
			_, ok = db.Served(apex)
			assert.False(t, ok)
			assert.Empty(t, webAddrs(db))
		})
	}
}

// A first Hold does not take a merged apex's version as its floor.
func TestHold_MergedApexIsNoFloor(t *testing.T) {
	current := apexBody(2, "")
	_, cfg := newStore(t, map[string]string{"Pilot.test.toml": apexBody(1, "10.9.0.1"), apex + ".toml": current})
	db := newConfigDB()
	require.NoError(t, db.ReloadAll("s3://zones", cfg))
	require.NoError(t, db.Hold(apex))
	assert.Empty(t, webAddrs(db))
	require.NoError(t, db.Protect(apex, ZoneVersion{Fence: 2, ETag: "other"}),
		"the merged version did not become a known floor")
}

// A full load that read an alias before the first Protect and completes after
// it is refused for the protected apex. A version served from the exact key
// before then stays, and other zones take the load.
func TestProtectedApex_FullLoadStartedBeforeProtect(t *testing.T) {
	current := apexBody(2, "")
	floor := ZoneVersion{Fence: 2, ETag: etagOf(current)}
	t.Run("alias only", func(t *testing.T) {
		alias := apexBody(2, "10.9.0.1")
		_, cfg := newStore(t, map[string]string{"archive/" + apex + ".toml": alias})
		db := newConfigDB()
		fresh, err := readZoneFiles("s3://zones", cfg, db.aliasOfProtected)
		require.NoError(t, err)
		require.NoError(t, db.Protect(apex, ZoneVersion{Fence: 2, ETag: etagOf(alias)}))
		db.ReplaceAll(fresh)
		_, ok := db.Served(apex)
		assert.False(t, ok, "an alias at the floor version is not installed")
		assert.Empty(t, webAddrs(db))
	})
	for _, servedBefore := range []bool{false, true} {
		t.Run(map[bool]string{false: "nothing served", true: "exact version served"}[servedBefore], func(t *testing.T) {
			st, cfg := newStore(t, map[string]string{apex + ".toml": current, "other.test.toml": otherBody("10.7.0.1")})
			db := newConfigDB()
			if servedBefore {
				require.NoError(t, db.ReloadAll("s3://zones", cfg))
			}
			st.put("Pilot.test.toml", apexBody(1, "10.9.0.1"))
			st.put("other.test.toml", otherBody("10.7.0.2"))
			fresh, err := readZoneFiles("s3://zones", cfg, db.aliasOfProtected)
			require.NoError(t, err)

			require.NoError(t, db.Protect(apex, floor))
			db.ReplaceAll(fresh)
			served, ok := db.Served(apex)
			assert.Equal(t, servedBefore, ok)
			if servedBefore {
				assert.Equal(t, floor, served)
			}
			assert.Empty(t, webAddrs(db), "the alias records are not served")
			recs := db.ZoneRecords("other.test", DomainLookup{Domain: "other.test.", Type: TypeA, Class: ClassIN})
			require.Len(t, recs, 1)
			assert.Equal(t, "10.7.0.2", recs[0].Address, "another zone takes the load")
		})
	}
}

// A protected zone read from disk is bound to its file bytes: another body at
// the same fence is refused, the same bytes are accepted, and a reply built
// from the served body is not sent after a newer body is installed.
func TestProtectedApex_LocalBodyBindsTheReply(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, apex+".toml")
	write := func(body string) { require.NoError(t, os.WriteFile(path, []byte(body), 0o600)) }
	install := func(db *Config) (ZoneVersion, error) {
		cand, err := ReadZone(path, time.Now(), nil)
		require.NoError(t, err)
		return db.InstallZone(cand)
	}
	a := apexBody(2, "10.9.0.1")
	write(a)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "other.test.toml"), []byte(otherBody("10.7.0.1")), 0o600))
	db := newConfigDB()
	require.NoError(t, db.Protect(apex, ZoneVersion{Fence: 2}))
	require.NoError(t, db.ReloadAll(dir, nil))
	_, _, _, fence := db.ResolveFence("web." + apex + ".")
	require.NotNil(t, fence)
	sends := func() bool { return db.Send([]Fence{*fence}, func() {}) }

	served, err := install(db)
	require.NoError(t, err, "the same bytes are accepted")
	assert.Equal(t, ZoneVersion{Fence: 2}, served, "a disk zone has no ETag")
	assert.True(t, sends())

	write(apexBody(2, ""))
	served, err = install(db)
	require.ErrorIs(t, err, ErrZoneRefused, "another body at the same fence is refused")
	assert.Equal(t, ZoneVersion{Fence: 2}, served)
	require.NoError(t, db.ReloadAll(dir, nil))
	assert.Equal(t, []string{"10.9.0.1"}, webAddrs(db))
	assert.True(t, sends(), "the served body is still the one the reply read")

	require.NoError(t, db.Hold(apex))
	require.NoError(t, db.Protect(apex, ZoneVersion{Fence: 2}))
	_, err = install(db)
	require.ErrorIs(t, err, ErrZoneRefused, "the held floor keeps its body")
	write(a)
	_, err = install(db)
	require.NoError(t, err, "the held body is installed again")
	assert.Equal(t, []string{"10.9.0.1"}, webAddrs(db))
	_, _, _, fence = db.ResolveFence("web." + apex + ".")
	require.NotNil(t, fence)

	write(apexBody(3, ""))
	served, err = install(db)
	require.NoError(t, err)
	assert.Equal(t, ZoneVersion{Fence: 3}, served)
	assert.Empty(t, webAddrs(db))
	assert.False(t, sends(), "a reply from the replaced body is not sent")

	require.NoError(t, os.WriteFile(filepath.Join(dir, "other.test.toml"), []byte(otherBody("10.7.0.2")), 0o600))
	cand, err := ReadZone(filepath.Join(dir, "other.test.toml"), time.Now(), nil)
	require.NoError(t, err)
	_, err = db.InstallZone(cand)
	require.NoError(t, err, "an unprotected disk zone takes another body")
	recs := db.ZoneRecords("other.test", DomainLookup{Domain: "other.test.", Type: TypeA, Class: ClassIN})
	require.Len(t, recs, 1)
	assert.Equal(t, "10.7.0.2", recs[0].Address)
}

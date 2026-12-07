package config

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A protected apex is read only from its exact key. A body stored under
// another spelling or another prefix of the apex key, even at a higher fence,
// is never mixed into the served version by the full load or installed by the
// poll, and other zones still load from any spelling.
func TestProtectedApex_OnlyTheExactKeyLoads(t *testing.T) {
	alias, current := apexBody(5, "10.9.0.1"), apexBody(2, "")
	otherAlias := strings.Replace(otherBody("10.7.0.1"), "other.test", "Other.Test", 1)
	floor := ZoneVersion{Fence: 2, ETag: etagOf(current)}
	for _, aliasKey := range []string{"Pilot.test.toml", "archive/" + apex + ".toml"} {
		t.Run(aliasKey, func(t *testing.T) {
			_, cfg := newStore(t, map[string]string{
				aliasKey:          alias,
				apex + ".toml":    current,
				"Other.test.toml": otherAlias,
			})
			db := newConfigDB()
			require.NoError(t, db.Protect(apex, floor))

			require.NoError(t, db.ReloadAll("s3://zones", cfg))
			served, _ := db.Served(apex)
			assert.Equal(t, floor, served)
			assert.Empty(t, webAddrs(db), "no record of the other key is served")
			_, ok := db.Served("other.test")
			assert.True(t, ok, "an unprotected zone still loads from another spelling")

			require.NoError(t, db.syncS3(context.Background(), newS3Client(cfg), "s3://zones", cfg))
			served, _ = db.Served(apex)
			assert.Equal(t, floor, served, "the poll does not install the other key")
			assert.Empty(t, webAddrs(db))

			served, err := reload(t, db, cfg)
			require.NoError(t, err)
			assert.Equal(t, floor, served)
			assert.Empty(t, webAddrs(db), "the acknowledged version has no withdrawn record")
		})
	}

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Pilot.test.toml"), []byte(alias), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, apex+".toml"), []byte(current), 0o600))
	disk := newConfigDB()
	require.NoError(t, disk.Protect(apex, ZoneVersion{Fence: 2}))
	require.NoError(t, disk.ReloadAll(dir, nil))
	served, _ := disk.Served(apex)
	assert.Equal(t, ZoneVersion{Fence: 2}, served)
	assert.Empty(t, webAddrs(disk), "a local load also reads only the exact file")
}

// A first floor at fence zero is known: Hold leaves it unknown, and Protect
// with the ETag of an unfenced body then lets that body load and answer.
func TestHold_FirstFloorAtFenceZero(t *testing.T) {
	v0 := apexBody(0, "10.9.0.5")
	st, cfg := newStore(t, map[string]string{apex + ".toml": v0})
	db := newConfigDB()
	require.NoError(t, db.Hold(apex))
	require.NoError(t, db.Protect(apex, ZoneVersion{ETag: etagOf(v0)}))

	served, err := reload(t, db, cfg)
	require.NoError(t, err)
	assert.Equal(t, ZoneVersion{ETag: etagOf(v0)}, served)
	assert.Equal(t, []string{"10.9.0.5"}, webAddrs(db))
	zone, auth, held := db.Resolve("web." + apex + ".")
	assert.Equal(t, apex, zone)
	assert.True(t, auth)
	assert.False(t, held)

	st.put(apex+".toml", apexBody(0, "10.9.0.6"))
	_, err = reload(t, db, cfg)
	require.ErrorIs(t, err, ErrZoneRefused, "another unfenced body is not the known floor")
	require.Error(t, db.Protect(apex, ZoneVersion{ETag: "other"}), "the known fence-zero floor conflicts")
}

// A zone whose name has a "toml" label is matched to its object by the final
// suffix only, and the poll loads it and keeps it.
func TestZoneKey_TomlLabel(t *testing.T) {
	const name = "apps.toml.example"
	body := strings.Replace(otherBody("10.7.0.9"), "other.test", name, 1)
	_, cfg := newStore(t, map[string]string{name + ".toml": body})
	db := newConfigDB()
	for range 2 {
		require.NoError(t, db.syncS3(context.Background(), newS3Client(cfg), "s3://zones", cfg))
		_, ok := db.Served(name)
		assert.True(t, ok)
	}
	require.NoError(t, checkConfigDomainMatch(name+".toml", name))
	require.Error(t, checkConfigDomainMatch(name+".toml", "apps.example"))
}

// Hold on a zone served without a guard keeps the served version as a known
// floor: a lower floor is ignored and another ETag at its fence conflicts.
func TestHold_ServedVersionIsAKnownFloor(t *testing.T) {
	v2, v3 := apexBody(2, "10.9.0.2"), apexBody(3, "")
	st, cfg := newStore(t, map[string]string{apex + ".toml": v3})
	db := newConfigDB()
	_, err := reload(t, db, cfg)
	require.NoError(t, err)

	require.NoError(t, db.Hold(apex))
	require.NoError(t, db.Protect(apex, ZoneVersion{Fence: 2, ETag: etagOf(v2)}))
	st.put(apex+".toml", v2)
	_, err = reload(t, db, cfg)
	require.ErrorIs(t, err, ErrZoneRefused)
	require.Error(t, db.Protect(apex, ZoneVersion{Fence: 3, ETag: "other"}))
}

// The file watch also reads a protected apex only from its exact file.
func TestProtectedApex_WatchReadsOnlyTheExactKey(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, apex+".toml"), []byte(apexBody(2, "")), 0o600))
	db := newConfigDB()
	require.NoError(t, db.Protect(apex, ZoneVersion{Fence: 2}))
	require.NoError(t, db.ReloadAll(dir, nil))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go db.MonitorConfig(ctx, dir, nil, time.Hour)

	// Events come in order, so once a marker written after the alias is
	// served, the watch has handled the alias too.
	marker := func(n int) string { return fmt.Sprintf("10.7.0.%d", n) }
	served := func(n int) bool {
		recs := db.ZoneRecords("other.test", DomainLookup{Domain: "other.test.", Type: TypeA, Class: ClassIN})
		return len(recs) == 1 && recs[0].Address == marker(n)
	}
	n := 0
	require.Eventually(t, func() bool {
		n++
		if os.WriteFile(filepath.Join(dir, "Pilot.test.toml"), []byte(apexBody(5, "10.9.0.1")), 0o600) != nil ||
			os.WriteFile(filepath.Join(dir, "other.test.toml"), []byte(otherBody(marker(n))), 0o600) != nil {
			return false
		}
		return served(n) || served(n-1)
	}, 10*time.Second, 50*time.Millisecond)
	n++
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Pilot.test.toml"), []byte(apexBody(6, "10.9.0.1")), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "other.test.toml"), []byte(otherBody(marker(n))), 0o600))
	require.Eventually(t, func() bool { return served(n) }, 10*time.Second, 10*time.Millisecond)

	v, _ := db.Served(apex)
	assert.Equal(t, ZoneVersion{Fence: 2}, v)
	assert.Empty(t, webAddrs(db))

	require.NoError(t, os.WriteFile(filepath.Join(dir, apex+".toml"), []byte(apexBody(3, "10.9.0.3")), 0o600))
	require.Eventually(t, func() bool { v, _ := db.Served(apex); return v.Fence == 3 }, 10*time.Second, 10*time.Millisecond,
		"the exact file is still watched")
	assert.Equal(t, []string{"10.9.0.3"}, webAddrs(db))
}

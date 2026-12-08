package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A floor at the served fence with another ETag conflicts with the served
// version: Protect fails, the guard and the served withdrawal do not change,
// and the other body is refused. A matching or higher floor still applies.
func TestProtect_ServedFenceConflict(t *testing.T) {
	old, withdrawn, conflicting := apexBody(2, "10.9.0.1"), apexBody(3, ""), apexBody(3, "10.9.0.1")
	st, cfg := newStore(t, map[string]string{apex + ".toml": withdrawn})
	db := newConfigDB()
	low := ZoneVersion{Fence: 2, ETag: etagOf(old)}
	require.NoError(t, db.Protect(apex, low))
	served, err := reload(t, db, cfg)
	require.NoError(t, err)
	require.Equal(t, ZoneVersion{Fence: 3, ETag: etagOf(withdrawn)}, served)

	err = db.Protect(apex, ZoneVersion{Fence: 3, ETag: etagOf(conflicting)})
	if assert.Error(t, err, "another body at the served fence conflicts") {
		assert.Contains(t, err.Error(), "served")
	}
	key, err := guardKey(apex)
	require.NoError(t, err)
	assert.Equal(t, zoneGuard{floor: low, known: true}, db.guards[key], "the guard does not change")
	got, ok := db.Served(apex)
	assert.True(t, ok)
	assert.Equal(t, served, got, "the withdrawal is still served")
	assert.Empty(t, webAddrs(db))

	st.put(apex+".toml", conflicting)
	_, err = reload(t, db, cfg)
	assert.ErrorIs(t, err, ErrZoneRefused, "the conflicting body is refused")
	require.Empty(t, webAddrs(db), "the withdrawn name is not served again")

	require.NoError(t, db.Protect(apex, served), "the served version is a valid floor")
	got, ok = db.Served(apex)
	assert.True(t, ok)
	assert.Equal(t, served, got)

	next := apexBody(4, "10.9.0.4")
	require.NoError(t, db.Protect(apex, ZoneVersion{Fence: 4, ETag: etagOf(next)}), "a higher floor applies")
	_, ok = db.Served(apex)
	assert.False(t, ok, "the version below the new floor is no longer served")
	st.put(apex+".toml", next)
	got, err = reload(t, db, cfg)
	require.NoError(t, err)
	assert.Equal(t, ZoneVersion{Fence: 4, ETag: etagOf(next)}, got)
	assert.Equal(t, []string{"10.9.0.4"}, webAddrs(db))
}

// A preloaded alias at the floor fence does not veto the first floor: Protect
// succeeds, the alias stops being served, and the exact key is served next.
func TestProtect_AliasDoesNotVetoTheFloor(t *testing.T) {
	alias, exact := apexBody(3, "10.9.0.1"), apexBody(3, "")
	st, cfg := newStore(t, map[string]string{"Pilot.test.toml": alias})
	db := newConfigDB()
	require.NoError(t, db.ReloadAll("s3://zones", cfg))
	served, ok := db.Served(apex)
	require.True(t, ok)
	require.Equal(t, ZoneVersion{Fence: 3, ETag: etagOf(alias)}, served)

	floor := ZoneVersion{Fence: 3, ETag: etagOf(exact)}
	require.NoError(t, db.Protect(apex, floor))
	_, ok = db.Served(apex)
	assert.False(t, ok)
	st.put(apex+".toml", exact)
	require.NoError(t, db.ReloadAll("s3://zones", cfg))
	served, ok = db.Served(apex)
	assert.True(t, ok)
	assert.Equal(t, floor, served)
	assert.Empty(t, webAddrs(db))
}

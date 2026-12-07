package config

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
)

// ErrZoneRefused reports a candidate zone that the protected-apex guard did not
// install or remove. The zone that was served before the call stays served.
var ErrZoneRefused = errors.New("zone refused by the protected apex guard")

// ZoneVersion identifies one committed version of a zone: the fence number the
// writer gave it and the ETag of the stored object.
type ZoneVersion struct {
	Fence uint64
	ETag  string
}

func (v ZoneVersion) String() string {
	return fmt.Sprintf("fence %d etag %q", v.Fence, v.ETag)
}

// versionOf is the version a parsed zone carries.
func versionOf(d Domain) ZoneVersion {
	return ZoneVersion{Fence: d.Fence, ETag: normaliseETag(d.ETag)}
}

// below reports whether v is older than floor, or another version at the same
// fence. An empty ETag on either side matches only an empty ETag.
func (v ZoneVersion) below(floor ZoneVersion) bool {
	return v.Fence < floor.Fence || (v.Fence == floor.Fence && v.ETag != floor.ETag)
}

// zoneGuard is the state of one protected zone: the lowest version it may
// serve, and whether it is held until a known floor is supplied.
type zoneGuard struct {
	floor ZoneVersion
	held  bool
}

// Protect guards zone with a known floor: from now on a version below floor,
// below the version served or at the served fence with another ETag is never
// installed, and the zone is never removed. A served version below floor stops
// being served, and queries under the zone fail until an acceptable version is
// installed. The floor only rises; a lower floor is ignored, and another ETag
// at the current floor fence is an error. Protect ends a Hold.
func (t *Config) Protect(zone string, floor ZoneVersion) error {
	zoneKey, err := guardKey(zone)
	if err != nil {
		return err
	}
	floor.ETag = normaliseETag(floor.ETag)

	t.Mu.Lock()
	defer t.Mu.Unlock()

	if cur, ok := t.guards[zoneKey]; ok {
		if cur.floor != (ZoneVersion{}) && cur.floor.Fence == floor.Fence && cur.floor.ETag != floor.ETag {
			return fmt.Errorf("protect zone %s: %v conflicts with floor %v", zoneKey, floor, cur.floor)
		}
		if floor.Fence <= cur.floor.Fence {
			floor = cur.floor
		}
	}
	t.setGuardLocked(zoneKey, zoneGuard{floor: floor})
	if served, ok := t.Domain[zoneKey]; ok && versionOf(served).below(floor) {
		t.evictLocked(zoneKey, "protected zone below its floor is no longer served")
	}
	return nil
}

// Hold guards zone while its floor is not known: it stops serving the zone and
// refuses every version until Protect supplies a floor. A floor already known
// is kept, so the floor that Protect then supplies can only raise it.
func (t *Config) Hold(zone string) error {
	zoneKey, err := guardKey(zone)
	if err != nil {
		return err
	}
	t.Mu.Lock()
	defer t.Mu.Unlock()
	g := t.guards[zoneKey]
	g.held = true
	t.setGuardLocked(zoneKey, g)
	t.evictLocked(zoneKey, "held protected zone is no longer served")
	return nil
}

func guardKey(zone string) (string, error) {
	zoneKey := CanonicalZone(strings.TrimSpace(zone))
	if zoneKey == "" || zoneKey == "." {
		return "", errors.New("protect zone: empty zone name")
	}
	return zoneKey, nil
}

// setGuardLocked records g for zoneKey. The caller holds the write lock.
func (t *Config) setGuardLocked(zoneKey string, g zoneGuard) {
	if t.guards == nil {
		t.guards = make(map[string]zoneGuard)
	}
	t.guards[zoneKey] = g
}

// evictLocked stops serving zoneKey. The caller holds the write lock.
func (t *Config) evictLocked(zoneKey, msg string) {
	served, ok := t.Domain[zoneKey]
	if !ok {
		return
	}
	t.dropZoneRecords(zoneKey, served.RecordRef)
	delete(t.Domain, zoneKey)
	slog.Warn(msg, "zone", zoneKey, "served", versionOf(served))
}

// Served returns the version of zone being served, and false when none is.
func (t *Config) Served(zone string) (ZoneVersion, bool) {
	t.Mu.RLock()
	defer t.Mu.RUnlock()
	d, ok := t.Domain[CanonicalZone(zone)]
	return versionOf(d), ok
}

// Resolve finds, in one read, the zone closest to name: a loaded zone gives
// (zone, true, false); a protected zone with no version loaded gives held, and
// such a name gets no answer and is not forwarded; no zone gives neither.
func (t *Config) Resolve(name string) (zone string, auth, held bool) {
	t.Mu.RLock()
	defer t.Mu.RUnlock()
	zone, auth, held, _ = t.resolveLocked(name)
	return zone, auth, held
}

// Held reports whether Resolve gives held for name.
func (t *Config) Held(name string) bool {
	_, _, held := t.Resolve(name)
	return held
}

// resolveLocked is Resolve, and also reports whether a protected zone is at or
// above the zone found. The caller holds the lock.
func (t *Config) resolveLocked(name string) (zone string, auth, held, guarded bool) {
	labels := strings.Split(CanonicalFQDN(name), ".")
	for i := range labels {
		candidate := strings.TrimSuffix(strings.Join(labels[i:], "."), ".")
		_, protected := t.guards[candidate]
		if _, ok := t.Domain[candidate]; ok {
			if zone == "" {
				zone, auth = candidate, true
			}
		} else if protected && zone == "" {
			return "", false, true, true
		}
		if protected && zone != "" {
			return zone, auth, false, true
		}
		if zone != "" && len(t.guards) == 0 {
			break
		}
	}
	return zone, auth, false, false
}

// Glue returns the records of name for qtype and qclass that an answer may add
// as additional data. Under a protected zone only the records of the zone that
// owns name count, so a held zone gives none; elsewhere every record does.
func (t *Config) Glue(name string, qtype, qclass uint16) []Records {
	t.Mu.RLock()
	defer t.Mu.RUnlock()
	key := DomainLookup{Domain: CanonicalFQDN(name), Type: qtype, Class: qclass}
	zone, _, _, guarded := t.resolveLocked(name)
	if !guarded {
		return slices.Clone(t.Records[key])
	}
	var out []Records
	for _, r := range t.Records[key] {
		if r.Zone == zone {
			out = append(out, r)
		}
	}
	return out
}

// admitLocked reports whether cand may replace the served version of zoneKey.
// The caller holds the write lock.
func (t *Config) admitLocked(zoneKey string, cand Domain) bool {
	g, guarded := t.guards[zoneKey]
	if !guarded {
		return true
	}
	v := versionOf(cand)
	if g.held {
		slog.Warn("held protected zone candidate refused", "zone", zoneKey, "candidate", v)
		return false
	}
	floor := g.floor
	if v.below(floor) {
		slog.Warn("protected zone candidate below its floor refused", "zone", zoneKey, "candidate", v, "floor", floor)
		return false
	}
	if served, ok := t.Domain[zoneKey]; ok && v.below(versionOf(served)) {
		slog.Warn("protected zone candidate below the served version refused",
			"zone", zoneKey, "candidate", v, "served", versionOf(served))
		return false
	}
	return true
}

// InstallZone replaces zone's records with cand's, as ReplaceZone does, and
// returns the version served after the call. For a protected zone a refused
// candidate leaves the served version in place and returns ErrZoneRefused.
func (t *Config) InstallZone(cand ConfigArr) (ZoneVersion, error) {
	t.Mu.Lock()
	defer t.Mu.Unlock()
	zoneKey := CanonicalZone(cand.Domain.Domain)
	if !t.admitLocked(zoneKey, cand.Domain) {
		return versionOf(t.Domain[zoneKey]), fmt.Errorf("install zone %s %v: %w", zoneKey, versionOf(cand.Domain), ErrZoneRefused)
	}
	t.replaceLocked(zoneKey, cand)
	return versionOf(t.Domain[zoneKey]), nil
}

// RemoveZone stops serving zone, as DeleteZone does. A protected zone is never
// removed: the call keeps its served version and returns ErrZoneRefused.
func (t *Config) RemoveZone(zone string) (ZoneVersion, error) {
	t.Mu.Lock()
	defer t.Mu.Unlock()
	zoneKey := CanonicalZone(zone)
	if _, guarded := t.guards[zoneKey]; guarded {
		slog.Warn("protected zone removal refused", "zone", zoneKey)
		return versionOf(t.Domain[zoneKey]), fmt.Errorf("remove zone %s: %w", zoneKey, ErrZoneRefused)
	}
	t.deleteLocked(zoneKey)
	return ZoneVersion{}, nil
}

// ReplaceAll swaps the whole database for fresh. A protected zone keeps its
// served version when fresh holds no acceptable candidate for it; with no
// served version either, it is left out. fresh must not be in use elsewhere.
func (t *Config) ReplaceAll(fresh *Config) {
	t.Mu.Lock()
	defer t.Mu.Unlock()
	for zoneKey := range t.guards {
		cand, inFresh := fresh.Domain[zoneKey]
		if inFresh && t.admitLocked(zoneKey, cand) {
			continue
		}
		if inFresh {
			fresh.dropZoneRecords(zoneKey, cand.RecordRef)
			delete(fresh.Domain, zoneKey)
		}
		served, ok := t.Domain[zoneKey]
		if !ok {
			continue
		}
		seen := make(map[DomainLookup]bool, len(served.RecordRef))
		for _, ref := range served.RecordRef {
			if seen[ref] {
				continue
			}
			seen[ref] = true
			for _, r := range t.Records[ref] {
				if r.Zone == zoneKey {
					fresh.Records[ref] = append(fresh.Records[ref], r)
				}
			}
		}
		fresh.Domain[zoneKey] = served
	}
	t.Records = fresh.Records
	t.Domain = fresh.Domain
}

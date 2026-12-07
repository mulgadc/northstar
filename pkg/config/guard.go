package config

import (
	"errors"
	"fmt"
	"log/slog"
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

// Protect guards zone: from now on a version below floor, below the version
// served or at the served fence with another ETag is never installed, and the
// zone is never removed. A served version below floor stops being served, and
// queries under the zone fail until an acceptable version is installed.
// The floor only rises; a lower floor is ignored, and another ETag at the
// current floor fence is an error.
func (t *Config) Protect(zone string, floor ZoneVersion) error {
	zoneKey := CanonicalZone(strings.TrimSpace(zone))
	if zoneKey == "" || zoneKey == "." {
		return errors.New("protect zone: empty zone name")
	}
	floor.ETag = normaliseETag(floor.ETag)

	t.Mu.Lock()
	defer t.Mu.Unlock()

	if t.floors == nil {
		t.floors = make(map[string]ZoneVersion)
	}
	if cur, ok := t.floors[zoneKey]; ok {
		if cur.Fence == floor.Fence && cur.ETag != floor.ETag {
			return fmt.Errorf("protect zone %s: %v conflicts with floor %v", zoneKey, floor, cur)
		}
		if floor.Fence <= cur.Fence {
			floor = cur
		}
	}
	t.floors[zoneKey] = floor

	if served, ok := t.Domain[zoneKey]; ok && versionOf(served).below(floor) {
		t.dropZoneRecords(zoneKey, served.RecordRef)
		delete(t.Domain, zoneKey)
		slog.Warn("protected zone below its floor is no longer served",
			"zone", zoneKey, "served", versionOf(served), "floor", floor)
	}
	return nil
}

// Served returns the version of zone being served, and false when none is.
func (t *Config) Served(zone string) (ZoneVersion, bool) {
	t.Mu.RLock()
	defer t.Mu.RUnlock()
	d, ok := t.Domain[CanonicalZone(zone)]
	return versionOf(d), ok
}

// Held reports whether name is under a protected zone that has no acceptable
// version loaded, with no loaded zone closer to name. Such a name gets no
// answer from this server and is not forwarded.
func (t *Config) Held(name string) bool {
	t.Mu.RLock()
	defer t.Mu.RUnlock()
	if len(t.floors) == 0 {
		return false
	}
	labels := strings.Split(CanonicalFQDN(name), ".")
	for i := range labels {
		candidate := strings.TrimSuffix(strings.Join(labels[i:], "."), ".")
		if _, ok := t.Domain[candidate]; ok {
			return false
		}
		if _, ok := t.floors[candidate]; ok {
			return true
		}
	}
	return false
}

// admitLocked reports whether cand may replace the served version of zoneKey.
// The caller holds the write lock.
func (t *Config) admitLocked(zoneKey string, cand Domain) bool {
	floor, guarded := t.floors[zoneKey]
	if !guarded {
		return true
	}
	v := versionOf(cand)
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
	if _, guarded := t.floors[zoneKey]; guarded {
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
	for zoneKey := range t.floors {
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

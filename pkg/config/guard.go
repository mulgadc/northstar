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
// serve, whether that floor is known, and whether the zone is held until a
// known floor is supplied. digest names the disk bytes of a floor taken from
// a served zone.
type zoneGuard struct {
	floor  ZoneVersion
	known  bool
	held   bool
	digest string
}

// refuses reports whether d is below the floor: an older version, another ETag
// at the floor fence, or other disk bytes than the floor's.
func (g zoneGuard) refuses(d Domain) bool {
	v := versionOf(d)
	return v.below(g.floor) || (v == g.floor && g.digest != "" && d.digest != g.digest)
}

// Protect guards zone with a known floor: from now on a version below floor,
// below the version served or at the served fence with another ETag is never
// installed, and the zone is never removed. A served version below floor, or
// one not read from the zone's exact key alone, stops being served, and
// queries under the zone fail until an acceptable version is installed.
// The floor only rises; a lower floor is ignored, and another ETag at the floor
// fence or the exact served fence is an error that changes nothing. Protect ends a Hold.
func (t *Config) Protect(zone string, floor ZoneVersion) error {
	zoneKey, err := guardKey(zone)
	if err != nil {
		return err
	}
	floor.ETag = normaliseETag(floor.ETag)

	t.Mu.Lock()
	changed := false
	defer t.unlockAndDrain(&changed)

	if served, ok := t.Domain[zoneKey]; ok && !served.alias {
		if v := versionOf(served); v.Fence == floor.Fence && v.ETag != floor.ETag {
			return fmt.Errorf("protect zone %s: %v conflicts with served version %v", zoneKey, floor, v)
		}
	}
	g := zoneGuard{floor: floor, known: true}
	if cur, ok := t.guards[zoneKey]; ok && cur.known {
		if cur.floor.Fence == floor.Fence && cur.floor.ETag != floor.ETag {
			return fmt.Errorf("protect zone %s: %v conflicts with floor %v", zoneKey, floor, cur.floor)
		}
		if floor.Fence <= cur.floor.Fence {
			g.floor, g.digest = cur.floor, cur.digest
		}
	}
	t.setGuardLocked(zoneKey, g)
	if served, ok := t.Domain[zoneKey]; ok && served.alias {
		changed = t.evictLocked(zoneKey, "protected zone not read from its exact key is no longer served")
	} else if ok && g.refuses(served) {
		changed = t.evictLocked(zoneKey, "protected zone below its floor is no longer served")
	}
	return nil
}

// Hold guards zone while its floor is not known: it stops serving the zone and
// refuses every version until Protect supplies a floor. The floor becomes the
// higher of the known floor and the version served from the exact key, so
// Protect can only raise it.
func (t *Config) Hold(zone string) error {
	zoneKey, err := guardKey(zone)
	if err != nil {
		return err
	}
	t.Mu.Lock()
	changed := false
	defer t.unlockAndDrain(&changed)
	g := t.guards[zoneKey]
	g.held = true
	if served, ok := t.Domain[zoneKey]; ok && !served.alias && served.Fence >= g.floor.Fence {
		g.floor, g.known, g.digest = versionOf(served), true, served.digest
	}
	t.setGuardLocked(zoneKey, g)
	changed = t.evictLocked(zoneKey, "held protected zone is no longer served")
	return nil
}

// aliasOfProtected reports whether key, the complete object key or a local
// file name, is not the exact canonical key of the protected zone domain.
func (t *Config) aliasOfProtected(key, domain string) bool {
	t.Mu.RLock()
	defer t.Mu.RUnlock()
	_, ok := t.guards[CanonicalZone(domain)]
	return ok && key != zoneObjectKey(domain)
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

// evictLocked stops serving zoneKey and reports whether it was served. The
// caller holds the write lock.
func (t *Config) evictLocked(zoneKey, msg string) bool {
	served, ok := t.Domain[zoneKey]
	if !ok {
		return false
	}
	t.dropZoneRecords(zoneKey, served.RecordRef)
	delete(t.Domain, zoneKey)
	slog.Warn(msg, "zone", zoneKey, "served", versionOf(served))
	return true
}

// unlockAndDrain releases the write lock. When a protected zone changed, it
// then waits for every send that checked the old version to finish.
func (t *Config) unlockAndDrain(changed *bool) {
	t.Mu.Unlock()
	if *changed {
		t.sendMu.Lock()
		t.sendMu.Unlock() //nolint:staticcheck // an empty section waits for the readers
	}
}

// Fence names the version of a protected zone that a reply was built from.
type Fence struct {
	Zone    string
	Version ZoneVersion
}

// fenceLocked is the fence for records of zone, or nil when zone is not
// protected. The caller holds the lock.
func (t *Config) fenceLocked(zone string) *Fence {
	if _, ok := t.guards[zone]; !ok {
		return nil
	}
	return &Fence{Zone: zone, Version: versionOf(t.Domain[zone])}
}

// Send calls write when every fence still names the served version, and
// reports whether it did. A change to a fenced zone returns only after a
// write already started here has finished. With no fence, write runs at once.
func (t *Config) Send(fences []Fence, write func()) bool {
	if len(fences) == 0 {
		write()
		return true
	}
	t.sendMu.RLock()
	defer t.sendMu.RUnlock()
	t.Mu.RLock()
	for _, f := range fences {
		d, ok := t.Domain[f.Zone]
		if !ok || versionOf(d) != f.Version {
			t.Mu.RUnlock()
			return false
		}
	}
	t.Mu.RUnlock()
	write()
	return true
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
	zone, auth, held, _ = t.ResolveFence(name)
	return zone, auth, held
}

// ResolveFence is Resolve, and also returns the fence of the zone found when
// that zone is protected, read in the same lock as the zone choice.
func (t *Config) ResolveFence(name string) (zone string, auth, held bool, fence *Fence) {
	t.Mu.RLock()
	defer t.Mu.RUnlock()
	zone, auth, held, _ = t.resolveLocked(name)
	if auth {
		fence = t.fenceLocked(zone)
	}
	return zone, auth, held, fence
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
// The fence is that of the owning zone when it is protected.
func (t *Config) Glue(name string, qtype, qclass uint16) ([]Records, *Fence) {
	t.Mu.RLock()
	defer t.Mu.RUnlock()
	key := DomainLookup{Domain: CanonicalFQDN(name), Type: qtype, Class: qclass}
	zone, auth, _, guarded := t.resolveLocked(name)
	if !guarded {
		return slices.Clone(t.Records[key]), nil
	}
	var out []Records
	for _, r := range t.Records[key] {
		if r.Zone == zone {
			out = append(out, r)
		}
	}
	if !auth || len(out) == 0 {
		return out, nil
	}
	return out, t.fenceLocked(zone)
}

// admitLocked reports whether cand may replace the served version of zoneKey.
// The caller holds the write lock.
func (t *Config) admitLocked(zoneKey string, cand Domain) bool {
	g, guarded := t.guards[zoneKey]
	if !guarded {
		return true
	}
	v := versionOf(cand)
	if cand.alias {
		slog.Warn("protected zone candidate not read from its exact key refused", "zone", zoneKey, "candidate", v)
		return false
	}
	if g.held {
		slog.Warn("held protected zone candidate refused", "zone", zoneKey, "candidate", v)
		return false
	}
	if g.refuses(cand) {
		slog.Warn("protected zone candidate below its floor refused", "zone", zoneKey, "candidate", v, "floor", g.floor)
		return false
	}
	if served, ok := t.Domain[zoneKey]; ok && (v.below(versionOf(served)) || (v == versionOf(served) && cand.digest != served.digest)) {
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
	changed := false
	defer t.unlockAndDrain(&changed)
	zoneKey := CanonicalZone(cand.Domain.Domain)
	if !t.admitLocked(zoneKey, cand.Domain) {
		return versionOf(t.Domain[zoneKey]), fmt.Errorf("install zone %s %v: %w", zoneKey, versionOf(cand.Domain), ErrZoneRefused)
	}
	_, changed = t.guards[zoneKey]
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
	changed := len(t.guards) > 0
	defer t.unlockAndDrain(&changed)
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

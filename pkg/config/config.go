// Package config holds northstar's server configuration and its in-memory zone
// database, loading, seeding and editing zones kept on disk or in S3.
package config

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/fsnotify/fsnotify"
	"github.com/miekg/dns"
	"github.com/pelletier/go-toml/v2"
)

type Config struct {
	Records map[DomainLookup][]Records
	Domain  map[string]Domain
	Mu      sync.RWMutex

	// guards holds the protected zones.
	guards map[string]zoneGuard
	// sendMu orders replies that read a protected zone against later changes
	// to that zone: a send holds it shared, a change waits for it exclusively.
	sendMu sync.RWMutex
}

type ConfigArr struct {
	Version  float32
	Domain   Domain
	Defaults Defaults
	Records  []Records
}

type Domain struct {
	Domain   string
	SOA      string
	Created  time.Time
	Modified time.Time
	// ETag is the source object's content hash, when the zone came from S3. It is
	// the change signal the reload poll compares: unlike Modified it does not
	// depend on clock precision or on the object being rewritten with same bytes.
	ETag string
	// Fence is the writer's version number for the zone, one above the version
	// it replaced. Zero when the writer does not fence its writes.
	Fence     uint64 `toml:"fence,omitempty"`
	Verified  bool
	Active    bool
	OwnerID   uint32
	RecordRef []DomainLookup

	// SOARecord, when set, is the SOA RDATA served for the zone in place of the
	// synthesised one, with SOATTL as its TTL. Route 53 serves the stored SOA.
	SOARecord string `toml:"soa_record,omitempty"`
	SOATTL    uint32 `toml:"soa_ttl,omitempty"`

	// alias is set when the zone holds a body read from a key other than its
	// exact key, or bodies merged from more than one key.
	alias bool
	// digest identifies the bytes of a zone read from disk, which has no ETag.
	digest string
}

type Defaults struct {
	TTL   uint32
	Type  uint16
	Class uint16
}

type Records struct {
	Domain     string
	Root       string
	TTL        uint32
	Type       uint16
	Class      uint16
	Preference uint16
	Address    string
	// SRV record fields (RFC 2782)
	Priority uint16
	Weight   uint16
	Port     uint16
	// CAA record fields (RFC 8659)
	CAAFlag uint8  `toml:"caa_flag"`
	CAATag  string `toml:"caa_tag"`
	// Strings holds a TXT record's character-strings in presentation format
	// (\" \\ \ddd escapes), each at most 255 bytes once decoded. Address is
	// ignored when it is set.
	Strings []string `toml:"strings,omitempty"`
	// Zone is the canonical name of the zone that loaded the record. A parent's
	// delegation and the child's apex NS share a lookup key, so each zone
	// answers and replaces only its own records there.
	Zone string `toml:"-"`
}

type DomainLookup struct {
	Domain string
	Type   uint16
	Class  uint16
}

// S3Config carries explicit credentials and endpoint for an S3-compatible zone
// backend (e.g. predastore). A nil S3Config means filesystem-only operation.
// This replaces the former environment-driven global session so the library can
// be embedded without reading process env or holding package-level state.
type S3Config struct {
	Endpoint  string `toml:"endpoint"`
	Region    string `toml:"region"`
	Bucket    string `toml:"bucket"`
	AccessKey string `toml:"access_key"`
	SecretKey string `toml:"secret_key"`
	// Insecure disables certificate verification for explicit programmatic use.
	// TOML excludes it so file-driven configuration cannot opt out.
	Insecure bool `toml:"-"`
}

// This package installs no logger. Setting the process-wide slog default is
// the entrypoint's job (cmd/northstar reads NORTHSTAR_LOG_IGNORE and
// NORTHSTAR_LOG_DEBUG); doing it here would hijack the logger of every binary
// that merely links this package.

// endpointSchemeRE matches a leading URI scheme.
var endpointSchemeRE = regexp.MustCompile(`^[^:]+://`)

// normalizeEndpoint defaults schemeless S3 endpoints to HTTPS. SDK v1 accepted
// bare host values, while SDK v2 requires BaseEndpoint to be an absolute URI.
func normalizeEndpoint(endpoint string) string {
	if endpointSchemeRE.MatchString(endpoint) {
		return endpoint
	}
	return "https://" + endpoint
}

// newS3Client builds an S3 client from explicit S3Config — no global state, no
// environment lookups. Options are set directly rather than resolved through
// config.LoadDefaultConfig, which would read AWS_* env vars and ~/.aws/config.
func newS3Client(cfg *S3Config) *s3.Client {
	opts := s3.Options{Region: cfg.Region}

	// A custom endpoint is an S3-compatible backend (e.g. predastore), which
	// serves path-style rather than virtual-host addressing.
	if cfg.Endpoint != "" {
		opts.BaseEndpoint = aws.String(normalizeEndpoint(cfg.Endpoint))
		opts.UsePathStyle = true
	}

	if cfg.AccessKey != "" && cfg.SecretKey != "" {
		opts.Credentials = credentials.NewStaticCredentialsProvider(cfg.AccessKey, cfg.SecretKey, "")
	}

	if cfg.Insecure {
		opts.HTTPClient = &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: explicit standalone opt-in for self-signed S3 endpoints
			},
		}
	}

	return s3.New(opts)
}

// CanonicalFQDN lowercases a name and gives it a trailing dot, which is the
// form record keys are stored in. DNS names are case-insensitive (RFC 1035
// §2.3.3), so every lookup has to compare canonical forms on both sides or a
// resolver using DNS 0x20 case randomisation cannot resolve anything we serve.
//
// dns.CanonicalName rather than strings.ToLower because RFC 4343 restricts the
// case rule to ASCII, and Unicode lowercasing would mangle bytes in a label.
func CanonicalFQDN(name string) string {
	return dns.CanonicalName(name)
}

// CanonicalZone is CanonicalFQDN without the trailing dot, the form the Domain
// map is keyed by. The root zone canonicalises to "." and is left as-is rather
// than becoming the empty string, which would collide with "no zone found".
func CanonicalZone(name string) string {
	c := CanonicalFQDN(name)
	if c == "." {
		return c
	}
	return strings.TrimSuffix(c, ".")
}

// zoneObjectKey is the S3 key a zone is stored under. S3 keys are
// case-sensitive while DNS names are not, so the key is always canonical —
// otherwise the same zone written as "Example.com" and read as "example.com"
// becomes two objects, and whichever the reader misses looks like a zone that
// does not exist.
func zoneObjectKey(domain string) string {
	return CanonicalZone(domain) + ".toml"
}

// FindZone walks up the domain labels to find which zone we are authoritative for.
// Returns the zone name and true if found, or empty string and false.
//
// The returned name is the canonical stored key, never the caller's spelling of
// it. Callers build NS and SOA lookups from this value, so handing back the
// query's case would push the mismatch one level down instead of fixing it.
func (c *Config) FindZone(name string) (string, bool) {
	c.Mu.RLock()
	defer c.Mu.RUnlock()

	// Walk up labels: "foo.bar.example.com." → "bar.example.com." → "example.com."
	labels := strings.Split(CanonicalFQDN(name), ".")
	for i := range labels {
		candidate := strings.Join(labels[i:], ".")
		// Strip trailing dot for domain map lookup
		stripped := strings.TrimSuffix(candidate, ".")
		if _, ok := c.Domain[stripped]; ok {
			return stripped, true
		}
	}
	return "", false
}

// NameExists checks if any records exist for a given domain name (any type).
// This drives the NODATA-vs-NXDOMAIN decision, so a case-sensitive comparison
// here returns a cacheable authoritative NXDOMAIN for a name that exists.
func (c *Config) NameExists(name string) bool {
	c.Mu.RLock()
	defer c.Mu.RUnlock()

	canonical := CanonicalFQDN(name)
	for key := range c.Records {
		if key.Domain == canonical {
			return true
		}
	}
	return false
}

func GenerateTestDomains(num int) *Config {
	t := &Config{}
	t.Records = make(map[DomainLookup][]Records, 1)
	t.Domain = make(map[string]Domain, 1)

	for i := range num {
		domain := fmt.Sprintf("test%d.net", i)

		var refs []DomainLookup

		for i2 := 1; i2 < 5; i2++ {
			ip := fmt.Sprintf("213.189.1.%d", i2)
			record := DomainLookup{Domain: domain, Type: 1, Class: 1}
			t.Records[record] = append(t.Records[record], Records{Domain: domain, Address: ip, Zone: domain})
			refs = append(refs, record)
		}

		record := DomainLookup{Domain: domain, Type: 16, Class: 1}
		t.Records[record] = append(t.Records[record], Records{Domain: domain, Address: "TESTRECORD", Zone: domain})
		refs = append(refs, record)

		t.Domain[domain] = Domain{Domain: domain, SOA: fmt.Sprintf("ns.%s", domain), RecordRef: refs}
	}
	return t
}

// MonitorConfig watches the zone source for changes and reloads zones live. For
// an s3:// zone_dir it polls every syncInterval (requires a non-nil s3cfg); for
// a filesystem path it uses fsnotify. It returns when ctx is cancelled, and logs
// and returns on fatal errors rather than exiting the process, so it is safe to
// run as an embedded goroutine.
func (config *Config) MonitorConfig(ctx context.Context, zone_dir string, s3cfg *S3Config, syncInterval time.Duration) {
	if syncInterval <= 0 {
		syncInterval = 30 * time.Second
	}

	if strings.HasPrefix(zone_dir, "s3://") {
		if s3cfg == nil {
			slog.Error("MonitorConfig: s3:// zone_dir requires S3 config", "zone_dir", zone_dir)
			return
		}

		svc := newS3Client(s3cfg)

		ticker := time.NewTicker(syncInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}

			slog.Debug("MonitorConfig: S3 check sync state")

			if err := config.syncS3(ctx, svc, zone_dir, s3cfg); err != nil {
				slog.Warn("MonitorConfig: S3 sync skipped", "zone_dir", zone_dir, "error", err)
			}
		}
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		slog.Error("MonitorConfig: failed to create watcher", "error", err)
		return
	}
	defer watcher.Close()

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case event, ok := <-watcher.Events:
				if !ok {
					return
				}
				slog.Debug("MonitorConfig: fsnotify event", "event", event)

				if event.Op&fsnotify.Write == fsnotify.Write || event.Op&fsnotify.Create == fsnotify.Create {
					slog.Info("MonitorConfig: zone file changed", "name", event.Name)

					myconfig, err := ReadZone(event.Name, time.Now(), nil)
					if err != nil {
						slog.Warn("MonitorConfig: read zone failed", "name", event.Name, "error", err)
						continue
					}

					if config.aliasOfProtected(filepath.Base(event.Name), myconfig.Domain.Domain) {
						slog.Warn("MonitorConfig: protected zone is read only from its exact key", "name", event.Name)
					} else if err := checkConfigDomainMatch(event.Name, myconfig.Domain.Domain); err == nil {
						config.ReplaceZone(myconfig)
					} else {
						slog.Error("MonitorConfig: domain and config file mismatch", "name", event.Name, "error", err)
					}
				}

				if event.Op&fsnotify.Remove == fsnotify.Remove {
					slog.Info("MonitorConfig: zone file removed", "name", event.Name)

					domain := strings.TrimSuffix(filepath.Base(event.Name), ".toml")
					config.DeleteZone(domain)
				}

			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				slog.Warn("MonitorConfig: watcher error", "error", err)
			}
		}
	}()

	if err := watcher.Add(zone_dir); err != nil {
		slog.Error("MonitorConfig: failed to watch zone dir", "zone_dir", zone_dir, "error", err)
		return
	}

	<-ctx.Done()
}

// listZoneObjects returns every object in the bucket, following continuation
// tokens. It fails on any page error, so callers never act on a partial listing.
func listZoneObjects(ctx context.Context, svc s3.ListObjectsV2APIClient, bucket string) ([]s3types.Object, error) {
	var objects []s3types.Object
	pager := s3.NewListObjectsV2Paginator(svc, &s3.ListObjectsV2Input{Bucket: aws.String(bucket)})
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list bucket %s: %w", bucket, err)
		}
		objects = append(objects, page.Contents...)
	}
	return objects, nil
}

// syncS3 performs one S3 reconcile pass: load new zones, reload changed ones,
// then purge zones no longer in the bucket. The purge runs only against a
// complete listing; a failed listing leaves the loaded zones untouched.
func (config *Config) syncS3(ctx context.Context, svc s3.ListObjectsV2APIClient, zone_dir string, s3cfg *S3Config) error {
	path := strings.Split(zone_dir, "s3://")
	if len(path) < 2 || path[1] == "" {
		return fmt.Errorf("invalid s3:// zone_dir %q", zone_dir)
	}

	objects, err := listZoneObjects(ctx, svc, path[1])
	if err != nil {
		return err
	}

	configsync := make(map[string]bool, len(objects))

	for _, item := range objects {
		slog.Debug("MonitorConfig: scanning", "key", *item.Key)

		if !strings.HasSuffix(*item.Key, ".toml") {
			continue
		}

		domain := strings.TrimSuffix(*item.Key, ".toml")
		configsync[domain] = true

		config.Mu.RLock()
		domainEntry, exists := config.Domain[domain]
		config.Mu.RUnlock()

		if exists && !zoneChanged(item, domainEntry) {
			continue
		}

		if exists {
			slog.Info("MonitorConfig: new config file detected, reloading", "key", *item.Key)
		}

		myconfig, err := ReadZone(fmt.Sprintf("%s/%s", zone_dir, *item.Key), *item.LastModified, s3cfg)
		if err != nil {
			slog.Warn("MonitorConfig: read zone failed", "key", *item.Key, "error", err)
			continue
		}

		if err := checkConfigDomainMatch(*item.Key, myconfig.Domain.Domain); err != nil {
			slog.Error("MonitorConfig: domain and config file mismatch, entry skipped", "domain", domain, "key", *item.Key, "error", err)
			continue
		}
		if config.aliasOfProtected(*item.Key, myconfig.Domain.Domain) {
			slog.Warn("MonitorConfig: protected zone is read only from its exact key", "key", *item.Key)
			continue
		}

		if exists {
			config.ReplaceZone(myconfig)
		} else {
			config.AddZone(myconfig)
		}
	}

	config.Mu.RLock()
	var toDelete []string
	for domain := range config.Domain {
		if !configsync[domain] {
			toDelete = append(toDelete, domain)
		}
	}
	config.Mu.RUnlock()

	for _, domain := range toDelete {
		slog.Debug("MonitorConfig: delete check", "domain", domain)
		config.DeleteZone(domain)
	}
	return nil
}

func ApplyDefaults(config *ConfigArr, lastModified time.Time) {
	var ttl uint32
	var rtype uint16
	var class uint16

	if config.Defaults.TTL > 0 {
		ttl = config.Defaults.TTL
	} else {
		ttl = 3600
	}

	if config.Defaults.Type > 0 {
		rtype = config.Defaults.Type
	} else {
		rtype = 1
	}

	if config.Defaults.Class > 0 {
		class = config.Defaults.Class
	} else {
		class = 1
	}

	if !lastModified.IsZero() {
		config.Domain.Modified = lastModified
	}

	for i := 0; i < len(config.Records); i++ {
		if config.Records[i].TTL == 0 {
			config.Records[i].TTL = ttl
		}

		if config.Records[i].Type == 0 {
			config.Records[i].Type = rtype
		}

		if config.Records[i].Class == 0 {
			config.Records[i].Class = class
		}

		// Set default MX record preference if undefined
		if config.Records[i].Type == 15 && config.Records[i].Preference == 0 {
			config.Records[i].Preference = 10
		}

		// Append the root domain to the record. Canonicalised because this string
		// becomes a map key, and a zone file spelling a label or its own domain
		// in mixed case would otherwise build a key no query can match.
		config.Records[i].Domain = CanonicalFQDN(fmt.Sprintf("%s%s.", config.Records[i].Domain, config.Domain.Domain))

		// Check record size, 255 bytes max
		rsize := len(config.Records[i].Address)
		if rsize > 255 {
			config.Records[i].Address = config.Records[i].Address[:255]
			slog.Warn("record size too large, 255 byte limit, truncated", "domain", config.Records[i].Domain)
		}
	}
}

// ReadZoneFiles loads all zone files from zone_dir. For an s3:// zone_dir, s3cfg
// must be non-nil; otherwise it reads from the local filesystem. A failure to
// enumerate the source returns an error; individual bad zones are logged and skipped.
func ReadZoneFiles(zone_dir string, s3cfg *S3Config) (*Config, error) {
	return readZoneFiles(zone_dir, s3cfg, nil)
}

// ReloadAll reads every zone from zone_dir and swaps the database, as
// ReadZoneFiles and ReplaceAll do. A protected zone is read only from its exact
// canonical key, so a body stored under another spelling never mixes with it.
func (t *Config) ReloadAll(zone_dir string, s3cfg *S3Config) error {
	fresh, err := readZoneFiles(zone_dir, s3cfg, t.aliasOfProtected)
	if err != nil {
		return err
	}
	t.ReplaceAll(fresh)
	return nil
}

// readZoneFiles is ReadZoneFiles. It skips each zone for which skip, when set,
// is true of the object key and the declared domain.
func readZoneFiles(zone_dir string, s3cfg *S3Config, skip func(key, domain string) bool) (*Config, error) {
	slog.Info("ReadZoneFiles: reading", "dir", zone_dir)

	t := &Config{}
	t.Domain = make(map[string]Domain, 4)
	t.Records = make(map[DomainLookup][]Records, 4)

	start := time.Now()

	if strings.HasPrefix(zone_dir, "s3://") {
		if s3cfg == nil {
			return nil, fmt.Errorf("s3:// zone_dir %q requires S3 config", zone_dir)
		}

		svc := newS3Client(s3cfg)

		path := strings.Split(zone_dir, "s3://")

		if len(path) < 2 {
			return nil, fmt.Errorf("invalid s3:// zone_dir %q", zone_dir)
		}

		objects, err := listZoneObjects(context.TODO(), svc, path[1])
		if err != nil {
			return nil, err
		}

		for _, item := range objects {
			if strings.HasSuffix(*item.Key, ".toml") {
				myconfig, err := ReadZone(fmt.Sprintf("%s/%s", zone_dir, *item.Key), *item.LastModified, s3cfg)

				if err == nil {
					err = checkConfigDomainMatch(*item.Key, myconfig.Domain.Domain)

					if err == nil && skip != nil && skip(*item.Key, myconfig.Domain.Domain) {
						slog.Warn("protected zone is read only from its exact key", "key", *item.Key)
					} else if err == nil {
						t.AddZone(myconfig)
					} else {
						slog.Error("unable to load item", "key", *item.Key, "error", err)
					}
				} else {
					slog.Error("unable to download item", "key", *item.Key, "error", err)
				}
			}
		}
	} else {
		files, err := os.ReadDir(zone_dir)

		if err != nil {
			return nil, fmt.Errorf("read zone dir %s: %w", zone_dir, err)
		}

		for _, file := range files {
			filename := fmt.Sprintf("%s/%s", zone_dir, file.Name())

			info, err := file.Info()
			if err != nil {
				slog.Warn("failed to get file info", "error", err)
				continue
			}

			myconfig, err := ReadZone(filename, info.ModTime(), nil)
			if err == nil && skip != nil && skip(file.Name(), myconfig.Domain.Domain) {
				slog.Warn("protected zone is read only from its exact key", "key", filename)
			} else if err == nil {
				t.AddZone(myconfig)
			}
		}
	}

	elapsed := time.Since(start)
	slog.Info("config files read", "elapsed", elapsed)

	return t, nil
}

func (t *Config) AddZone(myconfig ConfigArr) {
	t.Mu.Lock()
	changed := false
	defer t.unlockAndDrain(&changed)

	zoneKey := CanonicalZone(myconfig.Domain.Domain)
	if _, guarded := t.guards[zoneKey]; guarded {
		if t.admitLocked(zoneKey, myconfig.Domain) {
			t.replaceLocked(zoneKey, myconfig)
			changed = true
		}
		return
	}
	// A second body for the zone adds its records, so the zone keeps every
	// key it holds and is no longer the body of one exact key.
	if old, ok := t.Domain[zoneKey]; ok {
		myconfig.Domain.RecordRef = slices.Clone(old.RecordRef)
		myconfig.Domain.alias = true
	}
	t.insertZoneRecords(zoneKey, &myconfig)
	t.Domain[zoneKey] = myconfig.Domain

	slog.Info("added zone to local DNS DB", "domain", myconfig.Domain.Domain)
}

// ReplaceZone atomically swaps one zone's records and metadata, leaving every
// other zone untouched, so a per-zone reload never rebuilds the whole database.
// A protected zone takes only a candidate its guard admits.
func (t *Config) ReplaceZone(myconfig ConfigArr) {
	_, _ = t.InstallZone(myconfig)
}

// replaceLocked swaps zoneKey for myconfig. The caller holds the write lock.
func (t *Config) replaceLocked(zoneKey string, myconfig ConfigArr) {
	// Drop the previous incarnation of this zone, if present.
	if old, ok := t.Domain[zoneKey]; ok {
		t.dropZoneRecords(zoneKey, old.RecordRef)
	}

	myconfig.Domain.RecordRef = nil
	t.insertZoneRecords(zoneKey, &myconfig)
	t.Domain[zoneKey] = myconfig.Domain

	slog.Info("replaced zone in local DNS DB", "domain", myconfig.Domain.Domain, "records", len(myconfig.Records))
}

// DeleteZone stops serving domain. A protected zone is kept.
func (t *Config) DeleteZone(domain string) {
	_, _ = t.RemoveZone(domain)
}

// deleteLocked removes zoneKey. The caller holds the write lock.
func (t *Config) deleteLocked(zoneKey string) {
	record, ok := t.Domain[zoneKey]
	if !ok {
		return
	}

	t.dropZoneRecords(zoneKey, record.RecordRef)
	delete(t.Domain, zoneKey)

	slog.Info("DeleteZone: removed zone from local DNS DB", "domain", zoneKey)
}

// insertZoneRecords indexes a zone's records, tagged as the zone's own. The
// caller holds the write lock.
func (t *Config) insertZoneRecords(zoneKey string, myconfig *ConfigArr) {
	for _, item := range myconfig.Records {
		item.Zone = zoneKey
		record := DomainLookup{Domain: CanonicalFQDN(item.Domain), Type: item.Type, Class: item.Class}
		t.Records[record] = append(t.Records[record], item)
		myconfig.Domain.RecordRef = append(myconfig.Domain.RecordRef, record)
	}
}

// dropZoneRecords removes a zone's own records from its keys, leaving any
// other zone's records at the same key. The caller holds the write lock.
func (t *Config) dropZoneRecords(zoneKey string, refs []DomainLookup) {
	for _, ref := range refs {
		kept := slices.DeleteFunc(t.Records[ref], func(r Records) bool { return r.Zone == zoneKey })
		if len(kept) == 0 {
			delete(t.Records, ref)
		} else {
			t.Records[ref] = kept
		}
	}
}

// ZoneRecords returns a copy of zone's own records under key.
func (c *Config) ZoneRecords(zone string, key DomainLookup) []Records {
	zoneKey := CanonicalZone(zone)
	c.Mu.RLock()
	defer c.Mu.RUnlock()
	var out []Records
	for _, r := range c.Records[key] {
		if r.Zone == zoneKey {
			out = append(out, r)
		}
	}
	return out
}

// ReadZone parses a single zone file from the filesystem or S3. For an s3://
// zone_file, s3cfg must be non-nil.
func ReadZone(zone_file string, lastModified time.Time, s3cfg *S3Config) (myconfig ConfigArr, err error) {
	slog.Debug("ReadZone: parsing zone file", "file", zone_file, "modified", lastModified)

	if strings.HasPrefix(zone_file, "s3://") {
		if s3cfg == nil {
			return myconfig, errors.New("s3:// zone_file requires S3 config")
		}

		s3path := strings.Split(zone_file, "s3://")
		paths := strings.SplitN(s3path[1], "/", 2)

		if len(paths) < 2 {
			return myconfig, errors.New("path not found in S3")
		}

		svc := newS3Client(s3cfg)

		out, err := svc.GetObject(context.TODO(), &s3.GetObjectInput{
			Bucket: aws.String(paths[0]),
			Key:    aws.String(paths[1]),
		})

		if err != nil {
			if isNotFound(err) {
				return myconfig, fmt.Errorf("download %s: %w: %w", zone_file, ErrZoneNotFound, err)
			}
			return myconfig, fmt.Errorf("download %s: %w", zone_file, err)
		}
		defer func() { _ = out.Body.Close() }()

		body, err := io.ReadAll(out.Body)
		if err != nil {
			return myconfig, fmt.Errorf("read %s: %w", zone_file, err)
		}

		if len(body) == 0 {
			return myconfig, errors.New("config file empty")
		}

		if err := toml.Unmarshal(body, &myconfig); err != nil {
			return myconfig, err
		}

		// The object's own metadata beats whatever the caller passed: a caller
		// that stamps time.Now() would otherwise store a version that no listing
		// can ever match, reloading the zone on every poll thereafter. A backend
		// that does not date its objects is left to the caller's value.
		if out.LastModified != nil && !out.LastModified.IsZero() {
			lastModified = *out.LastModified
		}
		ApplyDefaults(&myconfig, lastModified)
		myconfig.Domain.ETag = normaliseETag(aws.ToString(out.ETag))
		myconfig.Domain.alias = paths[1] != zoneObjectKey(myconfig.Domain.Domain)
	} else {
		file, err := os.ReadFile(zone_file)

		if errors.Is(err, os.ErrNotExist) {
			return myconfig, fmt.Errorf("error reading %s: %w: %w", zone_file, ErrZoneNotFound, err)
		}
		if err != nil {
			return myconfig, fmt.Errorf("error reading %s: %w", zone_file, err)
		}

		if err := toml.Unmarshal(file, &myconfig); err != nil {
			return myconfig, err
		}
		ApplyDefaults(&myconfig, lastModified)
		myconfig.Domain.alias = filepath.Base(zone_file) != zoneObjectKey(myconfig.Domain.Domain)
		myconfig.Domain.digest = fmt.Sprintf("%x", sha256.Sum256(file))
	}

	return myconfig, nil
}

// normaliseETag strips the quoting and weak-validator prefix S3 wraps an ETag
// in, so a value from a listing compares equal to the same value from a GET.
func normaliseETag(etag string) string {
	return strings.Trim(strings.TrimPrefix(strings.TrimSpace(etag), "W/"), `"`)
}

// zoneChanged reports whether a listed object differs from the loaded zone.
// ETag answers "did the content change" directly, so it is preferred; the
// timestamp is the fallback for a backend that omits one.
func zoneChanged(item s3types.Object, loaded Domain) bool {
	if etag := normaliseETag(aws.ToString(item.ETag)); etag != "" && loaded.ETag != "" {
		return etag != loaded.ETag
	}

	if item.LastModified == nil {
		return false
	}

	return !item.LastModified.Equal(loaded.Modified)
}

// checkConfigDomainMatch rejects a zone file whose name disagrees with the
// domain it declares. Compared case-insensitively: the two are the same DNS
// name whatever their spelling, and rejecting the file outright would take the
// zone offline rather than serve it under a canonical key.
func checkConfigDomainMatch(filename string, domain string) (err error) {
	filecheck := strings.TrimSuffix(filepath.Base(filename), ".toml")

	if !strings.EqualFold(filecheck, domain) {
		err = fmt.Errorf("config file %s (%s) does not match domain entry %s", filename, filecheck, domain)
	}

	return err
}

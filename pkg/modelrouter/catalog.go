package modelrouter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	CatalogMetadataLimit = 2 << 20
	CatalogDocumentLimit = 8 << 20
	catalogParser        = "hf-model-info-v1"
)

// CatalogTarget is an explicit operator allowlist entry, never provider output.
// Version 1 selects every sibling in the repository, including support files.
type CatalogTarget struct {
	Family     string `json:"family"`
	Repository string `json:"repository"`
	Ref        string `json:"ref"`
}

type CatalogDigest struct {
	Algorithm  string `json:"algorithm"`
	Value      string `json:"value"`
	Provenance string `json:"provenance"`
}

type CatalogFile struct {
	Path           string        `json:"path"`
	Bytes          *int64        `json:"bytes"`
	SizeProvenance string        `json:"size_provenance"`
	Checksum       CatalogDigest `json:"checksum"`
}

// CatalogObservation is provider-declared metadata, never verified payload custody.
// Null sizes mean unknown. No router/provider registration consumes these records.
type CatalogObservation struct {
	SchemaVersion           int             `json:"schema_version"`
	CatalogID               string          `json:"catalog_id"`
	ObservationSHA256       string          `json:"observation_sha256"`
	Target                  CatalogTarget   `json:"target"`
	Provider                string          `json:"provider"`
	SourceURL               string          `json:"source_url"`
	Revision                string          `json:"revision"`
	Variant                 string          `json:"variant"`
	Architecture            []string        `json:"architecture"`
	ParameterCount          *int64          `json:"parameter_count"`
	DType                   string          `json:"dtype"`
	Format                  string          `json:"format"`
	Quantization            string          `json:"quantization"`
	License                 string          `json:"license"`
	LicenseReference        string          `json:"license_reference"`
	LicenseTextSHA256       *string         `json:"license_text_sha256"`
	Restrictions            json.RawMessage `json:"restrictions_and_card_metadata"`
	Access                  string          `json:"access"`
	Files                   []CatalogFile   `json:"files"`
	ManifestComplete        bool            `json:"manifest_complete"`
	TotalBytes              *int64          `json:"total_bytes"`
	SizeProvenance          string          `json:"size_provenance"`
	MetadataSHA256          string          `json:"metadata_sha256"`
	ClaimedRuntime          string          `json:"claimed_runtime"`
	MeasuredCompatibility   string          `json:"measured_compatibility"`
	RemoteCode              string          `json:"remote_code"`
	LocalAvailability       string          `json:"local_availability"`
	LocalInventoryReference string          `json:"local_inventory_reference"`
	ObservedAt              time.Time       `json:"observed_at"`
	UpstreamModified        *time.Time      `json:"upstream_modified"`
	ParserRevision          string          `json:"parser_revision"`
	Origin                  string          `json:"origin"`
	SourceRights            string          `json:"source_rights"`
	ReviewState             string          `json:"review_state"`
}

type Catalog struct {
	SchemaVersion     int                  `json:"schema_version"`
	DryRun            bool                 `json:"dry_run"`
	DownloadEnabled   bool                 `json:"download_enabled"`
	ActivationEnabled bool                 `json:"activation_enabled"`
	ScheduleEnabled   bool                 `json:"schedule_enabled"`
	Coverage          []CatalogTarget      `json:"coverage"`
	Items             []CatalogObservation `json:"items"`
}

// ArchiveReview is trusted local input. A metadata field cannot approve itself.
// Approval binds all catalog content except the local acquisition timestamp.
type ArchiveReview struct {
	ObservationSHA256     string `json:"observation_sha256"`
	State                 string `json:"state"`
	LicensePermitted      bool   `json:"license_permitted"`
	RemoteCodeNotRequired bool   `json:"remote_code_not_required"`
}

type ArchiveCapacity struct {
	ArchiveUsedBytes *int64    `json:"archive_used_bytes"`
	FreeSpaceBytes   *int64    `json:"free_space_bytes"`
	ObservedAt       time.Time `json:"observed_at"`
	Origin           string    `json:"origin"`
}

type ArchivePolicy struct {
	Allowlist           []CatalogTarget `json:"allowlist"`
	QuotaBytes          int64           `json:"quota_bytes"`
	FreeSpaceFloorBytes int64           `json:"free_space_floor_bytes"`
	MaxItemBytes        int64           `json:"max_item_bytes"`
	MaxItems            int             `json:"max_items"`
	Concurrency         int             `json:"concurrency"`
	Destination         string          `json:"destination"`
	Retention           string          `json:"retention"`
	Capacity            ArchiveCapacity `json:"capacity"`
	Reviews             []ArchiveReview `json:"reviews"`
}

type ArchivePlanItem struct {
	CatalogID           string `json:"catalog_id"`
	ObservationSHA256   string `json:"observation_sha256"`
	ReviewState         string `json:"review_state"`
	Disposition         string `json:"disposition"`
	Reason              string `json:"reason"`
	IncrementalBytes    int64  `json:"incremental_bytes"`
	RelativeDestination string `json:"relative_destination"`
}

type ArchivePlan struct {
	SchemaVersion     int               `json:"schema_version"`
	DryRun            bool              `json:"dry_run"`
	DownloadEnabled   bool              `json:"download_enabled"`
	ActivationEnabled bool              `json:"activation_enabled"`
	ScheduleEnabled   bool              `json:"schedule_enabled"`
	PolicySHA256      string            `json:"policy_sha256"`
	Policy            ArchivePolicy     `json:"policy"`
	Coverage          []CatalogTarget   `json:"coverage"`
	PlannedBytes      int64             `json:"planned_bytes"`
	PlannedItems      int               `json:"planned_items"`
	Items             []ArchivePlanItem `json:"items"`
}

var catalogComponent = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
var catalogSHA = regexp.MustCompile(`^[a-f0-9]{40}$`)
var catalogSHA256 = regexp.MustCompile(`^[a-f0-9]{64}$`)

func validCatalogTarget(t CatalogTarget) bool {
	parts := strings.Split(t.Repository, "/")
	return catalogComponent.MatchString(t.Family) && len(parts) == 2 &&
		catalogComponent.MatchString(parts[0]) && catalogComponent.MatchString(parts[1]) &&
		catalogComponent.MatchString(t.Ref) && !strings.Contains(t.Repository, "..") && !strings.Contains(t.Ref, "..")
}

func validateCatalogTargets(targets []CatalogTarget) error {
	if len(targets) == 0 || len(targets) > 8 {
		return fmt.Errorf("catalog requires 1-8 explicit repositories")
	}
	for _, t := range targets {
		if !validCatalogTarget(t) {
			return fmt.Errorf("invalid catalog allowlist")
		}
	}
	return nil
}

func catalogHash(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func catalogObjectHash(v any) string { data, _ := json.Marshal(v); return catalogHash(data) }
func catalogIdentity(o CatalogObservation) string {
	return catalogObjectHash([]string{o.Provider, o.Target.Repository, o.Revision, o.Variant})
}
func catalogObservationHash(o CatalogObservation) string {
	o.ObservationSHA256 = ""
	o.ObservedAt = time.Time{}
	return catalogObjectHash(o)
}

// DecodeCatalogJSON rejects ambiguous duplicate/case-folded keys, trailing data,
// excessive depth and unknown configuration fields. Provider parsing permits new
// fields but still rejects duplicate keys. No document content is executable.
func DecodeCatalogJSON(r io.Reader, limit int64, out any) error {
	data, err := readCatalogBytes(r, limit)
	if err != nil {
		return err
	}
	return decodeCatalogBytes(data, out, true)
}
func readCatalogBytes(r io.Reader, limit int64) ([]byte, error) {
	if limit < 1 || limit > CatalogDocumentLimit {
		return nil, fmt.Errorf("invalid catalog input limit")
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, fmt.Errorf("catalog input exceeds limit or cannot be read")
	}
	return data, nil
}
func decodeCatalogBytes(data []byte, out any, strict bool) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := catalogJSONValue(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("catalog json has trailing data")
	}
	d = json.NewDecoder(bytes.NewReader(data))
	if strict {
		d.DisallowUnknownFields()
	}
	if err := d.Decode(out); err != nil {
		return fmt.Errorf("invalid catalog json schema")
	}
	return nil
}
func catalogJSONValue(d *json.Decoder, depth int) error {
	if depth > 32 {
		return fmt.Errorf("catalog json exceeds depth limit")
	}
	token, err := d.Token()
	if err != nil {
		return fmt.Errorf("invalid catalog json")
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return fmt.Errorf("invalid catalog json key")
			}
			s, ok := key.(string)
			if !ok {
				return fmt.Errorf("invalid catalog json key")
			}
			// Match encoding/json's Unicode simple-fold field matching. Lowercase
			// alone misses aliases such as long s (ſ), permitting a later field
			// to overwrite an earlier value after this duplicate check.
			s = strings.Map(func(r rune) rune {
				canonical := r
				for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
					if next < canonical {
						canonical = next
					}
				}
				return canonical
			}, s)
			if seen[s] {
				return fmt.Errorf("duplicate catalog json key")
			}
			seen[s] = true
			if err := catalogJSONValue(d, depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return fmt.Errorf("invalid catalog json object")
		}
	case json.Delim('['):
		for d.More() {
			if err := catalogJSONValue(d, depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return fmt.Errorf("invalid catalog json array")
		}
	}
	return nil
}

func safeCatalogPath(name string) bool {
	if name == "" || len(name) > 512 || path.Clean(name) != name || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\:") {
		return false
	}
	for _, c := range name {
		if c < 32 || c == 127 {
			return false
		}
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." || part == "." || strings.TrimSpace(part) != part || strings.HasSuffix(part, ".") {
			return false
		}
		base := strings.ToLower(strings.SplitN(part, ".", 2)[0])
		if strings.EqualFold(part, ".git") || base == "con" || base == "prn" || base == "aux" || base == "nul" || len(base) == 4 && (strings.HasPrefix(base, "com") || strings.HasPrefix(base, "lpt")) && base[3] >= '0' && base[3] <= '9' {
			return false
		}
	}
	return true
}

// ValidateArchiveDestination observes an existing canonical directory only.
// It never creates a directory and rejects symlinks in any path component.
func ValidateArchiveDestination(destination string) error {
	for _, c := range destination {
		if c < 32 || c == 127 {
			return fmt.Errorf("destination control characters are denied")
		}
	}
	if !filepath.IsAbs(destination) || filepath.Clean(destination) != destination || destination == string(filepath.Separator) {
		return fmt.Errorf("destination must be an existing canonical absolute directory")
	}
	resolved, err := filepath.EvalSymlinks(destination)
	if err != nil || resolved != destination {
		return fmt.Errorf("destination symlinks or missing directories are denied")
	}
	info, err := os.Lstat(destination)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("destination is not a directory")
	}
	return nil
}

func catalogAdd(a, b int64) (int64, bool) {
	if a < 0 || b < 0 || a > math.MaxInt64-b {
		return 0, false
	}
	return a + b, true
}

func validateArchivePolicy(p ArchivePolicy) error {
	if err := validateCatalogTargets(p.Allowlist); err != nil {
		return err
	}
	if p.QuotaBytes <= 0 || p.MaxItemBytes <= 0 || p.MaxItemBytes > p.QuotaBytes || p.FreeSpaceFloorBytes < 0 || p.MaxItems < 1 || p.MaxItems > 64 || p.Concurrency < 1 || p.Concurrency > 4 || p.Retention != "retain_all" || len(p.Reviews) > 64 {
		return fmt.Errorf("invalid archive policy bounds or retention")
	}
	c := p.Capacity
	if c.ArchiveUsedBytes == nil || c.FreeSpaceBytes == nil || *c.ArchiveUsedBytes < 0 || *c.FreeSpaceBytes < 0 || c.ObservedAt.IsZero() || (c.Origin != "synthetic" && c.Origin != "live_filesystem") {
		return fmt.Errorf("unknown or invalid archive capacity")
	}
	seen := map[string]bool{}
	for _, r := range p.Reviews {
		if !catalogSHA256.MatchString(r.ObservationSHA256) || seen[r.ObservationSHA256] || (r.State != "approved_for_planning" && r.State != "rejected") {
			return fmt.Errorf("invalid or duplicate archive review")
		}
		seen[r.ObservationSHA256] = true
	}
	return ValidateArchiveDestination(p.Destination)
}

// PlanModelArchive has no network, payload write, runtime, deletion or scheduling
// capability. It budgets full bytes even for an existing unverified local copy.
// Capacity is a trusted observation; the CLI refreshes live observations first.
func PlanModelArchive(ctx context.Context, catalog Catalog, p ArchivePolicy) (*ArchivePlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateArchivePolicy(p); err != nil {
		return nil, err
	}
	data, err := json.Marshal(catalog)
	if err != nil || len(data) > CatalogDocumentLimit || catalog.SchemaVersion != 1 || !catalog.DryRun || catalog.DownloadEnabled || catalog.ActivationEnabled || catalog.ScheduleEnabled || len(catalog.Items) == 0 || len(catalog.Items) > 64 {
		return nil, fmt.Errorf("invalid or oversized catalog")
	}
	if err := validateCatalogTargets(catalog.Coverage); err != nil {
		return nil, err
	}
	allowed := map[CatalogTarget]bool{}
	for _, t := range p.Allowlist {
		allowed[t] = true
	}
	covered := map[CatalogTarget]bool{}
	for _, t := range catalog.Coverage {
		if covered[t] {
			return nil, fmt.Errorf("duplicate catalog coverage target")
		}
		covered[t] = true
	}
	reviews := map[string]ArchiveReview{}
	for _, r := range p.Reviews {
		reviews[r.ObservationSHA256] = r
	}
	items := append([]CatalogObservation(nil), catalog.Items...)
	sort.Slice(items, func(i, j int) bool {
		if items[i].CatalogID != items[j].CatalogID {
			return items[i].CatalogID < items[j].CatalogID
		}
		return items[i].ObservationSHA256 < items[j].ObservationSHA256
	})
	conflicts := map[string]bool{}
	observations := map[string]string{}
	observedTargets := map[CatalogTarget]bool{}
	for _, o := range items {
		if err := validateCatalogObservation(o); err != nil {
			return nil, err
		}
		if !covered[o.Target] {
			return nil, fmt.Errorf("catalog coverage mismatch")
		}
		observedTargets[o.Target] = true
		if o.Origin == "fixture" && p.Capacity.Origin != "synthetic" || o.Origin == "live" && p.Capacity.Origin != "live_filesystem" {
			return nil, fmt.Errorf("fixture and live capacity must remain separate")
		}
		if prev, ok := observations[o.CatalogID]; ok && prev != o.ObservationSHA256 {
			conflicts[o.CatalogID] = true
		}
		observations[o.CatalogID] = o.ObservationSHA256
	}
	if len(observedTargets) != len(covered) {
		return nil, fmt.Errorf("catalog coverage has unobserved targets")
	}
	plan := &ArchivePlan{SchemaVersion: 1, DryRun: true, Policy: p, PolicySHA256: catalogObjectHash(p), Coverage: catalog.Coverage, Items: []ArchivePlanItem{}}
	seen := map[string]bool{}
	for _, o := range items {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if seen[o.ObservationSHA256] {
			continue
		}
		seen[o.ObservationSHA256] = true
		r, reviewed := reviews[o.ObservationSHA256]
		row := ArchivePlanItem{CatalogID: o.CatalogID, ObservationSHA256: o.ObservationSHA256, ReviewState: "unreviewed", Disposition: "excluded", RelativeDestination: o.CatalogID}
		if reviewed {
			row.ReviewState = r.State
		}
		reason := ""
		switch {
		case !allowed[o.Target]:
			reason = "not_allowlisted"
		case conflicts[o.CatalogID]:
			reason = "conflicting_observations"
		case !catalogSHA.MatchString(o.Revision):
			reason = "revision_unresolved"
		case !o.ManifestComplete || o.TotalBytes == nil:
			reason = "unknown_size"
		case *o.TotalBytes > p.MaxItemBytes:
			reason = "item_too_large"
		case o.Access != "public_ungated":
			reason = "access_denied_or_unknown"
		case o.License == "unknown" || !reviewed:
			reason = "license_unreviewed"
		case r.State != "approved_for_planning" || !r.LicensePermitted:
			reason = "license_not_permitted"
		case o.RemoteCode == "declared_or_code_present" || !r.RemoteCodeNotRequired:
			reason = "remote_code_not_cleared"
		}
		if reason == "" {
			for _, f := range o.Files {
				if f.Checksum.Algorithm == "unknown" {
					reason = "checksum_unknown"
					break
				}
			}
		}
		// No overwrite/merge even in a hypothetical plan. All item data would live
		// below a digest-named directory; an occupied target must be reviewed later.
		if reason == "" {
			_, err := os.Lstat(filepath.Join(p.Destination, o.CatalogID))
			if err == nil {
				reason = "destination_occupied"
			} else if !os.IsNotExist(err) {
				reason = "destination_unavailable"
			}
		}
		if reason == "" {
			next, ok := catalogAdd(plan.PlannedBytes, *o.TotalBytes)
			quota, qOK := catalogAdd(*p.Capacity.ArchiveUsedBytes, next)
			floor, fOK := catalogAdd(next, p.FreeSpaceFloorBytes)
			switch {
			case !ok || !qOK || !fOK:
				reason = "size_overflow"
			case plan.PlannedItems >= p.MaxItems:
				reason = "max_items"
			case quota > p.QuotaBytes:
				reason = "quota_exceeded"
			case floor > *p.Capacity.FreeSpaceBytes:
				reason = "free_space_floor"
			default:
				plan.PlannedBytes = next
				plan.PlannedItems++
				row.Disposition = "planned"
				row.IncrementalBytes = *o.TotalBytes
				reason = "fits_snapshot_only"
			}
		}
		row.Reason = reason
		plan.Items = append(plan.Items, row)
	}
	encoded, err := json.Marshal(plan)
	if err != nil || len(encoded) > CatalogDocumentLimit {
		return nil, fmt.Errorf("archive plan exceeds output bound")
	}
	return plan, nil
}

func validateCatalogObservation(o CatalogObservation) error {
	if o.SchemaVersion != 1 || o.Provider != "huggingface" || o.Variant != "repository_snapshot" || !validCatalogTarget(o.Target) || o.CatalogID != catalogIdentity(o) || o.ObservationSHA256 != catalogObservationHash(o) || !catalogSHA256.MatchString(o.MetadataSHA256) || o.ParserRevision != catalogParser || o.ObservedAt.IsZero() || (o.Origin != "fixture" && o.Origin != "live") || o.ReviewState != "unreviewed" || o.LocalAvailability != "unknown" || o.MeasuredCompatibility != "untested" || len(o.Files) > 256 {
		return fmt.Errorf("invalid catalog observation or digest")
	}
	if o.Revision != "unknown" && !catalogSHA.MatchString(o.Revision) {
		return fmt.Errorf("invalid catalog revision")
	}
	seen := map[string]bool{}
	total := int64(0)
	known := len(o.Files) > 0
	for _, f := range o.Files {
		key := strings.ToLower(f.Path)
		if !safeCatalogPath(f.Path) || seen[key] {
			return fmt.Errorf("unsafe or duplicate manifest path")
		}
		seen[key] = true
		if f.Bytes == nil {
			known = false
		} else {
			var ok bool
			total, ok = catalogAdd(total, *f.Bytes)
			if !ok {
				return fmt.Errorf("invalid or overflowing manifest size")
			}
		}
		switch f.Checksum.Algorithm {
		case "sha256":
			if !catalogSHA256.MatchString(f.Checksum.Value) {
				return fmt.Errorf("invalid sha256 checksum")
			}
		case "git_blob_sha1":
			if !catalogSHA.MatchString(f.Checksum.Value) {
				return fmt.Errorf("invalid git blob checksum")
			}
		case "unknown":
			if f.Checksum.Value != "" {
				return fmt.Errorf("invalid unknown checksum")
			}
		default:
			return fmt.Errorf("unsupported checksum algorithm")
		}
	}
	for name := range seen {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if seen[parent] {
				return fmt.Errorf("manifest file and directory conflict")
			}
		}
	}
	if o.ManifestComplete != (len(o.Files) > 0) || known && (o.TotalBytes == nil || *o.TotalBytes != total) || !known && o.TotalBytes != nil {
		return fmt.Errorf("inconsistent manifest total")
	}
	return nil
}

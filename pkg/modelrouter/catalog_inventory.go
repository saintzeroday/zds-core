package modelrouter

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

// CatalogInventoryRequest is trusted operator input, never provider/model output.
// Mappings must cover every manifest entry exactly once. No discovery is done.
type CatalogInventoryRequest struct {
	ObservationSHA256 string                    `json:"observation_sha256"`
	Revision          string                    `json:"revision"`
	Root              string                    `json:"root"`
	Mappings          []CatalogInventoryMapping `json:"mappings"`
	MaxFiles          int                       `json:"max_files"`
	MaxFileBytes      int64                     `json:"max_file_bytes"`
	MaxTotalBytes     int64                     `json:"max_total_bytes"`
	ReadDeadlineMS    int64                     `json:"read_deadline_ms"`
}

type CatalogInventoryMapping struct {
	ManifestPath string `json:"manifest_path"`
	LocalPath    string `json:"local_path"`
}

type CatalogInventoryFile struct {
	ManifestPath   string         `json:"manifest_path"`
	LocalPath      string         `json:"local_path"`
	ExpectedBytes  *int64         `json:"expected_bytes"`
	ExpectedDigest CatalogDigest  `json:"expected_digest"`
	MeasuredBytes  *int64         `json:"measured_bytes"`
	MeasuredDigest *CatalogDigest `json:"measured_digest"`
	Status         string         `json:"status"`
	Reason         string         `json:"reason"`
}

// CatalogInventory is separate measurement evidence, not an approval, reservation,
// safety/license/compatibility assessment, or proof of immutable custody.
type CatalogInventory struct {
	SchemaVersion     int                    `json:"schema_version"`
	CatalogID         string                 `json:"catalog_id"`
	ObservationSHA256 string                 `json:"observation_sha256"`
	Revision          string                 `json:"revision"`
	CatalogObservedAt time.Time              `json:"catalog_observed_at"`
	RequestSHA256     string                 `json:"request_sha256"`
	Origin            string                 `json:"origin"`
	StartedAt         time.Time              `json:"started_at"`
	FinishedAt        time.Time              `json:"finished_at"`
	Status            string                 `json:"status"`
	StableSnapshot    bool                   `json:"stable_snapshot"`
	DownloadEnabled   bool                   `json:"download_enabled"`
	ActivationEnabled bool                   `json:"activation_enabled"`
	ScheduleEnabled   bool                   `json:"schedule_enabled"`
	Files             []CatalogInventoryFile `json:"files"`
}

func inventoryObservation(c Catalog, request CatalogInventoryRequest) (CatalogObservation, error) {
	data, err := json.Marshal(c)
	if err != nil || len(data) > CatalogDocumentLimit || c.SchemaVersion != 1 || !c.DryRun || c.DownloadEnabled || c.ActivationEnabled || c.ScheduleEnabled || len(c.Items) == 0 || len(c.Items) > 64 {
		return CatalogObservation{}, fmt.Errorf("invalid inventory catalog")
	}
	if err := validateCatalogTargets(c.Coverage); err != nil {
		return CatalogObservation{}, err
	}
	covered := map[CatalogTarget]bool{}
	for _, t := range c.Coverage {
		if covered[t] {
			return CatalogObservation{}, fmt.Errorf("duplicate catalog coverage")
		}
		covered[t] = true
	}
	seen := map[string]bool{}
	targets := map[CatalogTarget]bool{}
	var selected CatalogObservation
	for _, o := range c.Items {
		if err := validateCatalogObservation(o); err != nil {
			return CatalogObservation{}, err
		}
		if !covered[o.Target] || seen[o.ObservationSHA256] {
			return CatalogObservation{}, fmt.Errorf("invalid or duplicate catalog observation coverage")
		}
		seen[o.ObservationSHA256] = true
		targets[o.Target] = true
		if o.ObservationSHA256 == request.ObservationSHA256 {
			selected = o
		}
	}
	if len(targets) != len(covered) || selected.ObservationSHA256 == "" || !catalogSHA.MatchString(request.Revision) || selected.Revision != request.Revision || !selected.ManifestComplete {
		return CatalogObservation{}, fmt.Errorf("inventory requires an exact observation and complete pinned manifest")
	}
	return selected, nil
}

func inventoryMappings(o CatalogObservation, p CatalogInventoryRequest) (map[string]string, error) {
	if p.MaxFiles < 1 || p.MaxFiles > 256 || len(o.Files) > p.MaxFiles || len(p.Mappings) != len(o.Files) || p.MaxFileBytes < 1 || p.MaxTotalBytes < 1 || p.MaxFileBytes > p.MaxTotalBytes || p.ReadDeadlineMS < 1 || p.ReadDeadlineMS > 300000 {
		return nil, fmt.Errorf("invalid inventory limits or mapping coverage")
	}
	manifest := map[string]bool{}
	total := int64(0)
	for _, f := range o.Files {
		manifest[f.Path] = true
		if f.Bytes != nil {
			var ok bool
			total, ok = catalogAdd(total, *f.Bytes)
			if !ok || *f.Bytes > p.MaxFileBytes || total > p.MaxTotalBytes {
				return nil, fmt.Errorf("inventory exceeds byte budget")
			}
		}
	}
	mappings := map[string]string{}
	local := map[string]bool{}
	// ASCII local names avoid Unicode normalization/case ambiguity across filesystems.
	for _, m := range p.Mappings {
		if !manifest[m.ManifestPath] || mappings[m.ManifestPath] != "" || !safeCatalogPath(m.LocalPath) || !utf8.ValidString(m.LocalPath) || len(strings.Split(m.LocalPath, "/")) > 32 {
			return nil, fmt.Errorf("invalid inventory mapping")
		}
		for _, r := range m.LocalPath {
			if r > 126 {
				return nil, fmt.Errorf("inventory local names must be ascii")
			}
		}
		key := strings.ToLower(m.LocalPath)
		if local[key] {
			return nil, fmt.Errorf("duplicate inventory local path")
		}
		local[key] = true
		mappings[m.ManifestPath] = m.LocalPath
	}
	for name := range local {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if local[parent] {
				return nil, fmt.Errorf("inventory file and directory conflict")
			}
		}
	}
	return mappings, nil
}

// ReconcileCatalogInventory reads only explicitly mapped regular files. Context
// deadlines are checked between reads; a blocked filesystem syscall cannot be
// forcibly interrupted. The operator must supply a stable, trusted local filesystem.
func ReconcileCatalogInventory(ctx context.Context, c Catalog, p CatalogInventoryRequest) (*CatalogInventory, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("inventory cancelled")
	}
	o, err := inventoryObservation(c, p)
	if err != nil {
		return nil, err
	}
	mappings, err := inventoryMappings(o, p)
	if err != nil {
		return nil, err
	}
	if err := ValidateArchiveDestination(p.Root); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(p.ReadDeadlineMS)*time.Millisecond)
	defer cancel()
	root, err := os.OpenRoot(p.Root)
	if err != nil {
		return nil, fmt.Errorf("inventory root unavailable")
	}
	defer root.Close()
	anchor, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("inventory root unavailable")
	}
	defer anchor.Close()
	rootInfo, err := anchor.Stat()
	if err != nil || !inventoryRootMatches(p.Root, rootInfo) {
		return nil, fmt.Errorf("inventory root changed or unsupported")
	}
	report := &CatalogInventory{SchemaVersion: 1, CatalogID: o.CatalogID, ObservationSHA256: o.ObservationSHA256, Revision: o.Revision, CatalogObservedAt: o.ObservedAt, RequestSHA256: catalogObjectHash(p), Origin: "selected_local_files", StartedAt: time.Now().UTC(), Files: []CatalogInventoryFile{}}
	if o.Origin == "fixture" {
		report.Origin = "synthetic_fixture"
	}
	infos := make([]os.FileInfo, len(o.Files))
	remainingBytes := p.MaxTotalBytes
	for i, expected := range o.Files {
		row := CatalogInventoryFile{ManifestPath: expected.Path, LocalPath: mappings[expected.Path], ExpectedBytes: expected.Bytes, ExpectedDigest: expected.Checksum, Status: "unknown", Reason: "metadata_unknown"}
		if ctx.Err() != nil {
			row.Reason = "cancelled_or_deadline"
		} else if expected.Bytes != nil && expected.Checksum.Algorithm != "unknown" {
			f, openErr := inventoryOpen(anchor, row.LocalPath)
			if openErr != nil {
				row.Reason = "unsafe_or_unavailable"
				if os.IsNotExist(openErr) {
					row.Status = "missing"
					row.Reason = "not_found"
				}
			} else {
				info, statErr := f.Stat()
				if statErr != nil || !info.Mode().IsRegular() {
					row.Reason = "not_regular_or_unavailable"
				} else if info.Size() != *expected.Bytes {
					row.Status = "mismatch"
					row.Reason = "size_mismatch"
					n := info.Size()
					row.MeasuredBytes = &n
				} else if *expected.Bytes > remainingBytes {
					row.Reason = "byte_budget_exhausted"
				} else {
					digest, n, readErr := inventoryHash(ctx, f, expected.Checksum.Algorithm, *expected.Bytes)
					remainingBytes -= n
					row.MeasuredBytes = &n
					if readErr != nil {
						row.Reason = "read_failed_changed_or_cancelled"
					} else {
						row.MeasuredDigest = &CatalogDigest{Algorithm: expected.Checksum.Algorithm, Value: digest, Provenance: "measured_selected_file_bytes"}
						after, statErr := f.Stat()
						if statErr != nil || !inventorySameFile(info, after) {
							row.Reason = "file_changed"
						} else {
							infos[i] = after
							if digest == expected.Checksum.Value {
								row.Status = "verified"
								row.Reason = "bytes_match_only"
							} else {
								row.Status = "mismatch"
								row.Reason = "checksum_mismatch"
							}
						}
					}
				}
				f.Close()
			}
		}
		report.Files = append(report.Files, row)
	}
	// Reopen and rehash exact mappings, within the original total read budget.
	// This detects persistent content changes even when filesystem timestamps collide;
	// it does not establish an atomic snapshot or future availability.
	rootOK := inventoryRootMatches(p.Root, rootInfo)
	for i, info := range infos {
		if info == nil {
			continue
		}
		same := false
		if ctx.Err() == nil && rootOK {
			f, e := inventoryOpen(anchor, report.Files[i].LocalPath)
			if e == nil {
				same = inventoryRecheck(ctx, f, info, *report.Files[i].MeasuredDigest, &remainingBytes)
				f.Close()
			}
		}
		if !same {
			report.Files[i].Status = "unknown"
			report.Files[i].Reason = "file_root_changed_or_deadline"
		}
	}
	rootOK = rootOK && inventoryRootMatches(p.Root, rootInfo)
	if !rootOK {
		for i := range report.Files {
			report.Files[i].Status = "unknown"
			report.Files[i].Reason = "root_changed"
		}
	}
	if ctx.Err() != nil {
		for i := range report.Files {
			if report.Files[i].Status == "verified" {
				report.Files[i].Status = "unknown"
				report.Files[i].Reason = "cancelled_or_deadline"
			}
		}
	}
	report.Status = inventoryAggregate(report.Files)
	report.FinishedAt = time.Now().UTC()
	return report, nil
}

// inventoryRecheck compares a fresh bounded read to the original measurement.
// The caller owns remainingBytes and applies this sequentially to the report.
func inventoryRecheck(ctx context.Context, f *os.File, before os.FileInfo, measured CatalogDigest, remainingBytes *int64) bool {
	if ctx.Err() != nil || before.Size() < 0 || before.Size() > *remainingBytes {
		return false
	}
	now, err := f.Stat()
	if err != nil || !inventorySameFile(before, now) {
		return false
	}
	digest, n, err := inventoryHash(ctx, f, measured.Algorithm, before.Size())
	*remainingBytes -= n
	if err != nil || n != before.Size() || digest != measured.Value {
		return false
	}
	after, err := f.Stat()
	return err == nil && inventorySameFile(now, after)
}

func inventoryAggregate(files []CatalogInventoryFile) string {
	counts := map[string]int{}
	for _, f := range files {
		counts[f.Status]++
	}
	if counts["verified"] == len(files) {
		return "verified"
	}
	if counts["mismatch"] > 0 {
		return "mismatch"
	}
	if counts["verified"] > 0 {
		return "partial"
	}
	if counts["missing"] == len(files) {
		return "missing"
	}
	return "unknown"
}

func inventoryHash(ctx context.Context, r io.Reader, algorithm string, size int64) (string, int64, error) {
	var h hash.Hash
	switch algorithm {
	case "sha256":
		h = sha256.New()
	case "git_blob_sha1":
		h = sha1.New()
		fmt.Fprintf(h, "blob %d\x00", size)
	default:
		return "", 0, fmt.Errorf("unsupported inventory digest")
	}
	buf := make([]byte, 64<<10)
	n := int64(0)
	// Never read beyond the authorized declared size; growth is checked by fstat.
	for n < size {
		if ctx.Err() != nil {
			return "", n, fmt.Errorf("inventory cancelled")
		}
		want := int64(len(buf))
		if size-n < want {
			want = size - n
		}
		count, err := r.Read(buf[:want])
		if count > 0 {
			h.Write(buf[:count])
			n += int64(count)
		}
		if err != nil && !(err == io.EOF && n == size) || count == 0 {
			return "", n, fmt.Errorf("inventory short or failed read")
		}
	}
	if ctx.Err() != nil {
		return "", n, fmt.Errorf("inventory cancelled")
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

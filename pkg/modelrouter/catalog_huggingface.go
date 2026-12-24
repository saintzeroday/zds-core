package modelrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

// ScanHuggingFaceCatalog contacts only the public metadata endpoint. It never
// reads token caches, environment credentials, model cards, resolve/blob URLs,
// Python modules or payloads. Requests are sequential, without retries/redirects.
func ScanHuggingFaceCatalog(ctx context.Context, targets []CatalogTarget) (*Catalog, error) {
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  15 * time.Second,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 32 << 10,
	}
	defer transport.CloseIdleConnections()
	return scanHuggingFaceHTTP(ctx, targets, transport, time.Now)
}

// The transport seam is package-private for in-memory tests, never configurable
// from metadata, CLI flags, environment URLs or a persisted policy.
func scanHuggingFaceHTTP(ctx context.Context, targets []CatalogTarget, transport http.RoundTripper, now func() time.Time) (*Catalog, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	return scanHuggingFace(ctx, targets, "live", func(t CatalogTarget) ([]byte, time.Time, error) {
		u := "https://huggingface.co/api/models/" + t.Repository + "/revision/" + t.Ref + "?blobs=true"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("invalid metadata request")
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "zds-core-metadata-catalog/1")
		response, err := client.Do(req)
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("metadata request failed or cancelled")
		}
		defer response.Body.Close()
		media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if response.StatusCode != http.StatusOK || err != nil || media != "application/json" || response.ContentLength > CatalogMetadataLimit || response.Header.Get("Link") != "" || response.Header.Get("Content-Encoding") != "" {
			return nil, time.Time{}, fmt.Errorf("metadata response status, type, encoding, pagination or size rejected")
		}
		data, err := readCatalogBytes(response.Body, CatalogMetadataLimit)
		return data, now().UTC(), err
	})
}

// ScanHuggingFaceFixtures applies the same parser with explicit synthetic origin.
// Map keys are exact repository IDs. No fixture can claim live acquisition.
func ScanHuggingFaceFixtures(ctx context.Context, targets []CatalogTarget, fixtures map[string][]byte, observedAt time.Time) (*Catalog, error) {
	return scanHuggingFace(ctx, targets, "fixture", func(t CatalogTarget) ([]byte, time.Time, error) {
		data, ok := fixtures[t.Repository]
		if !ok {
			return nil, time.Time{}, fmt.Errorf("missing metadata fixture")
		}
		return data, observedAt, nil
	})
}

func scanHuggingFace(ctx context.Context, targets []CatalogTarget, origin string, acquire func(CatalogTarget) ([]byte, time.Time, error)) (*Catalog, error) {
	if err := validateCatalogTargets(targets); err != nil {
		return nil, err
	}
	ordered := append([]CatalogTarget(nil), targets...)
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if a.Repository != b.Repository {
			return a.Repository < b.Repository
		}
		if a.Ref != b.Ref {
			return a.Ref < b.Ref
		}
		return a.Family < b.Family
	})
	catalog := &Catalog{SchemaVersion: 1, DryRun: true, Coverage: []CatalogTarget{}, Items: []CatalogObservation{}}
	seen := map[CatalogTarget]bool{}
	total := 0
	for _, target := range ordered {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if seen[target] {
			continue
		}
		seen[target] = true
		data, observedAt, err := acquire(target)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		total += len(data)
		if len(data) > CatalogMetadataLimit || total > CatalogDocumentLimit {
			return nil, fmt.Errorf("metadata scan exceeds input budget")
		}
		item, err := parseHuggingFaceMetadata(target, data, origin, observedAt)
		if err != nil {
			return nil, err
		}
		catalog.Coverage = append(catalog.Coverage, target)
		catalog.Items = append(catalog.Items, item)
	}
	encoded, err := json.Marshal(catalog)
	if err != nil || len(encoded) > CatalogDocumentLimit {
		return nil, fmt.Errorf("catalog exceeds output budget")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return catalog, nil
}

type hfCatalogMetadata struct {
	ID           string                     `json:"id"`
	SHA          string                     `json:"sha"`
	Private      *bool                      `json:"private"`
	Disabled     *bool                      `json:"disabled"`
	Gated        json.RawMessage            `json:"gated"`
	LastModified *time.Time                 `json:"lastModified"`
	Library      string                     `json:"library_name"`
	Card         map[string]json.RawMessage `json:"cardData"`
	Config       struct {
		Architectures []string        `json:"architectures"`
		ModelType     string          `json:"model_type"`
		DType         string          `json:"torch_dtype"`
		AutoMap       json.RawMessage `json:"auto_map"`
		Quantization  json.RawMessage `json:"quantization_config"`
	} `json:"config"`
	Safetensors struct {
		Total *int64 `json:"total"`
	} `json:"safetensors"`
	Siblings []struct {
		Path   string `json:"rfilename"`
		Size   *int64 `json:"size"`
		BlobID string `json:"blobId"`
		LFS    *struct {
			Size   *int64 `json:"size"`
			SHA256 string `json:"sha256"`
		} `json:"lfs"`
	} `json:"siblings"`
}

func parseHuggingFaceMetadata(target CatalogTarget, data []byte, origin string, observedAt time.Time) (CatalogObservation, error) {
	var m hfCatalogMetadata
	if len(data) > CatalogMetadataLimit {
		return CatalogObservation{}, fmt.Errorf("metadata exceeds response budget")
	}
	if err := decodeCatalogBytes(data, &m, false); err != nil {
		return CatalogObservation{}, err
	}
	if m.ID != target.Repository {
		return CatalogObservation{}, fmt.Errorf("metadata repository does not match allowlist")
	}
	if m.SHA == "" {
		m.SHA = "unknown"
	} else if !catalogSHA.MatchString(m.SHA) {
		return CatalogObservation{}, fmt.Errorf("invalid resolved revision")
	}
	if catalogSHA.MatchString(target.Ref) && target.Ref != m.SHA {
		return CatalogObservation{}, fmt.Errorf("resolved revision does not match requested pin")
	}
	if len(m.Siblings) > 256 {
		return CatalogObservation{}, fmt.Errorf("repository manifest exceeds 256 entries")
	}
	if m.Safetensors.Total != nil && *m.Safetensors.Total < 0 {
		return CatalogObservation{}, fmt.Errorf("invalid parameter count")
	}
	card, _ := json.Marshal(m.Card)
	o := CatalogObservation{
		SchemaVersion: 1, Target: target, Provider: "huggingface", SourceURL: "https://huggingface.co/" + target.Repository,
		Revision: m.SHA, Variant: "repository_snapshot", Architecture: m.Config.Architectures, ParameterCount: m.Safetensors.Total,
		DType: catalogUnknown(m.Config.DType), Format: "repository_snapshot_all_files", Quantization: "unknown",
		License: catalogUnknown(catalogCardString(m.Card, "license")), LicenseReference: catalogUnknown(catalogCardString(m.Card, "license_link")),
		Restrictions: card, Access: "unknown", Files: []CatalogFile{}, ManifestComplete: len(m.Siblings) > 0,
		SizeProvenance: "sum_of_all_model_info_siblings; unknown_if_any_size_absent", MetadataSHA256: catalogHash(data),
		ClaimedRuntime: catalogUnknown(m.Library), MeasuredCompatibility: "untested", RemoteCode: "unknown_not_declared",
		LocalAvailability: "unknown", LocalInventoryReference: "not_inspected; no_local_credit", ObservedAt: observedAt,
		UpstreamModified: m.LastModified, ParserRevision: catalogParser, Origin: origin, SourceRights: "public_metadata_license_unreviewed", ReviewState: "unreviewed",
	}
	if origin == "fixture" {
		o.SourceRights = "hand_authored_synthetic"
	}
	if len(o.Architecture) == 0 {
		o.Architecture = []string{catalogUnknown(m.Config.ModelType)}
	}
	sort.Strings(o.Architecture)
	if m.Private != nil && !*m.Private && string(m.Gated) == "false" && (m.Disabled == nil || !*m.Disabled) {
		o.Access = "public_ungated"
	}
	if m.Private != nil && *m.Private {
		o.Access = "private"
	}
	if string(m.Gated) == `"manual"` || string(m.Gated) == `"auto"` || string(m.Gated) == "true" {
		o.Access = "gated"
	}
	if m.Disabled != nil && *m.Disabled {
		o.Access = "disabled"
	}
	if len(m.Config.AutoMap) > 0 && !bytes.Equal(m.Config.AutoMap, []byte("null")) && !bytes.Equal(m.Config.AutoMap, []byte("{}")) {
		o.RemoteCode = "declared_or_code_present"
	}
	if len(m.Config.Quantization) > 0 && !bytes.Equal(m.Config.Quantization, []byte("null")) {
		o.Quantization = string(m.Config.Quantization)
	}
	known := len(m.Siblings) > 0
	total := int64(0)
	for _, s := range m.Siblings {
		f := CatalogFile{Path: s.Path, Bytes: s.Size, SizeProvenance: "model_info.siblings.size", Checksum: CatalogDigest{Algorithm: "unknown", Provenance: "not_supplied"}}
		if s.LFS != nil {
			if s.Size != nil && s.LFS.Size != nil && *s.Size != *s.LFS.Size {
				return CatalogObservation{}, fmt.Errorf("conflicting lfs and file sizes")
			}
			if f.Bytes == nil {
				f.Bytes = s.LFS.Size
				f.SizeProvenance = "model_info.siblings.lfs.size"
			}
			if s.LFS.SHA256 != "" {
				f.Checksum = CatalogDigest{"sha256", s.LFS.SHA256, "provider_declared_lfs; payload_not_verified"}
			}
		} else if s.BlobID != "" {
			f.Checksum = CatalogDigest{"git_blob_sha1", s.BlobID, "provider_declared_git_object; includes_git_blob_header; payload_not_verified"}
		}
		if f.Bytes == nil {
			known = false
			f.SizeProvenance = "unknown_not_supplied"
		} else {
			var ok bool
			total, ok = catalogAdd(total, *f.Bytes)
			if !ok {
				return CatalogObservation{}, fmt.Errorf("manifest size invalid or overflowing")
			}
		}
		if strings.HasSuffix(strings.ToLower(f.Path), ".py") {
			o.RemoteCode = "declared_or_code_present"
		}
		o.Files = append(o.Files, f)
	}
	sort.Slice(o.Files, func(i, j int) bool { return o.Files[i].Path < o.Files[j].Path })
	if known {
		o.TotalBytes = &total
	}
	o.CatalogID = catalogIdentity(o)
	o.ObservationSHA256 = catalogObservationHash(o)
	if err := validateCatalogObservation(o); err != nil {
		return CatalogObservation{}, err
	}
	return o, nil
}

func catalogUnknown(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}
func catalogCardString(card map[string]json.RawMessage, key string) string {
	var v string
	_ = json.Unmarshal(card[key], &v)
	return v
}

// ReadCatalogFile bounds and snapshots an explicitly selected local regular file.
// Callers must keep their input directory stable; no secrets are auto-discovered.
func ReadCatalogFile(name string, limit int64) ([]byte, error) {
	// Implementation lives here with all catalog input acquisition, not in the
	// planner. This is metadata/config input only, never an artifact destination.
	return readCatalogLocalFile(name, limit)
}

package modelrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var catalogTestTime = time.Date(2026, 9, 16, 0, 0, 0, 0, time.UTC)
var catalogTestTarget = CatalogTarget{"Qwen", "fixture/Qwen-tiny", "main"}

func catalogTestData(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/catalog/qwen.json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func catalogTestMutation(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(catalogTestData(t), &m); err != nil {
		t.Fatal(err)
	}
	mutate(m)
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func catalogTestScan(t *testing.T) *Catalog {
	t.Helper()
	c, err := ScanHuggingFaceFixtures(context.Background(), []CatalogTarget{catalogTestTarget}, map[string][]byte{catalogTestTarget.Repository: catalogTestData(t)}, catalogTestTime)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func catalogTestInt(v int64) *int64 { return &v }
func catalogTestPolicy(t *testing.T, c *Catalog) ArchivePolicy {
	t.Helper()
	p := ArchivePolicy{Allowlist: c.Coverage, QuotaBytes: 10000, FreeSpaceFloorBytes: 100, MaxItemBytes: 5000, MaxItems: 8, Concurrency: 1, Destination: t.TempDir(), Retention: "retain_all", Capacity: ArchiveCapacity{catalogTestInt(100), catalogTestInt(20000), catalogTestTime, "synthetic"}}
	for _, o := range c.Items {
		p.Reviews = append(p.Reviews, ArchiveReview{o.ObservationSHA256, "approved_for_planning", true, true})
	}
	return p
}
func catalogTestRehash(c *Catalog, p *ArchivePolicy) {
	for i := range c.Items {
		c.Items[i].CatalogID = catalogIdentity(c.Items[i])
		c.Items[i].ObservationSHA256 = catalogObservationHash(c.Items[i])
	}
	p.Reviews = nil
	for _, o := range c.Items {
		p.Reviews = append(p.Reviews, ArchiveReview{o.ObservationSHA256, "approved_for_planning", true, true})
	}
}

func TestCatalogDeterminismAndFourFamilyCoverage(t *testing.T) {
	var targets []CatalogTarget
	fixtures := map[string][]byte{}
	for _, name := range []string{"qwen", "glm", "kimi", "deepseek"} {
		data, err := os.ReadFile("testdata/catalog/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var m hfCatalogMetadata
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		targets = append(targets, CatalogTarget{name, m.ID, "main"})
		fixtures[m.ID] = data
	}
	targets = append(targets, targets[0])
	c1, err := ScanHuggingFaceFixtures(context.Background(), targets, fixtures, catalogTestTime)
	if err != nil {
		t.Fatal(err)
	}
	for i, j := 0, len(targets)-1; i < j; i, j = i+1, j-1 {
		targets[i], targets[j] = targets[j], targets[i]
	}
	c2, err := ScanHuggingFaceFixtures(context.Background(), targets, fixtures, catalogTestTime)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c1, c2) || len(c1.Items) != 4 {
		t.Fatal("scan is not stable and deduplicated")
	}
	p := catalogTestPolicy(t, c1)
	plan, err := PlanModelArchive(context.Background(), *c1, p)
	if err != nil {
		t.Fatal(err)
	}
	if plan.PlannedItems != 1 || plan.PlannedBytes != 1200 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	reasons := map[string]bool{}
	for _, row := range plan.Items {
		reasons[row.Reason] = true
	}
	for _, want := range []string{"fits_snapshot_only", "unknown_size", "item_too_large", "access_denied_or_unknown"} {
		if !reasons[want] {
			t.Errorf("missing %s", want)
		}
	}
	repeated, err := PlanModelArchive(context.Background(), *c2, p)
	if err != nil || !reflect.DeepEqual(plan, repeated) {
		t.Fatal("plan not deterministic")
	}
	entries, err := os.ReadDir(p.Destination)
	if err != nil || len(entries) != 0 {
		t.Fatal("dry run wrote archive files")
	}
	if !plan.DryRun || plan.DownloadEnabled || plan.ActivationEnabled || plan.ScheduleEnabled {
		t.Fatal("unsafe plan flags")
	}
}

func TestCatalogRevisionLicenseAndReviewBinding(t *testing.T) {
	c := catalogTestScan(t)
	p := catalogTestPolicy(t, c)
	old := c.Items[0]
	license := catalogTestMutation(t, func(m map[string]any) { m["cardData"].(map[string]any)["license"] = "other" })
	newItem, err := parseHuggingFaceMetadata(catalogTestTarget, license, "fixture", catalogTestTime)
	if err != nil {
		t.Fatal(err)
	}
	if newItem.CatalogID != old.CatalogID || newItem.ObservationSHA256 == old.ObservationSHA256 || newItem.MetadataSHA256 == old.MetadataSHA256 {
		t.Fatal("license change failed identity split")
	}
	c.Items = []CatalogObservation{newItem}
	plan, err := PlanModelArchive(context.Background(), *c, p)
	if err != nil || plan.Items[0].Reason != "license_unreviewed" {
		t.Fatal("stale review approved changed license")
	}
	c.Items = append(c.Items, old)
	p.Reviews = append(p.Reviews, ArchiveReview{newItem.ObservationSHA256, "approved_for_planning", true, true})
	plan, err = PlanModelArchive(context.Background(), *c, p)
	if err != nil || len(plan.Items) != 2 || plan.PlannedItems != 0 {
		t.Fatal("conflicting observations not retained and denied")
	}
	for _, row := range plan.Items {
		if row.Reason != "conflicting_observations" {
			t.Fatal(row)
		}
	}
	revised := catalogTestMutation(t, func(m map[string]any) { m["sha"] = strings.Repeat("e", 40) })
	newRevision, err := parseHuggingFaceMetadata(catalogTestTarget, revised, "fixture", catalogTestTime)
	if err != nil || newRevision.CatalogID == old.CatalogID {
		t.Fatal("revision not explicit")
	}
	refreshed, err := parseHuggingFaceMetadata(catalogTestTarget, catalogTestData(t), "fixture", catalogTestTime.Add(time.Hour))
	if err != nil || refreshed.ObservationSHA256 != old.ObservationSHA256 {
		t.Fatal("acquisition time churned content identity")
	}
	c.Items = []CatalogObservation{old}
	c.Items[0].License = "forged"
	if _, err := PlanModelArchive(context.Background(), *c, p); err == nil {
		t.Fatal("tampered catalog accepted")
	}
}

func TestCatalogParserRejectsAmbiguousOrUnsafeEvidence(t *testing.T) {
	mutations := map[string]func(map[string]any){
		"wrong_repository": func(m map[string]any) { m["id"] = "attacker/repo" },
		"mutable_revision": func(m map[string]any) { m["sha"] = "latest" },
		"negative_size":    func(m map[string]any) { m["siblings"].([]any)[0].(map[string]any)["size"] = -1 },
		"overflow":         func(m map[string]any) { m["siblings"].([]any)[0].(map[string]any)["size"] = int64(math.MaxInt64) },
		"lfs_disagreement": func(m map[string]any) { m["siblings"].([]any)[2].(map[string]any)["size"] = 401 },
		"bad_checksum":     func(m map[string]any) { m["siblings"].([]any)[0].(map[string]any)["blobId"] = "bad" },
		"duplicate_path":   func(m map[string]any) { s := m["siblings"].([]any); m["siblings"] = append(s, s[0]) },
		"case_collision":   func(m map[string]any) { s := m["siblings"].([]any); s[1].(map[string]any)["rfilename"] = "CONFIG.JSON" },
		"too_many_files": func(m map[string]any) {
			s := m["siblings"].([]any)
			for len(s) <= 256 {
				s = append(s, s[0])
			}
			m["siblings"] = s
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			if _, err := parseHuggingFaceMetadata(catalogTestTarget, catalogTestMutation(t, mutate), "fixture", catalogTestTime); err == nil {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
	for _, bad := range []string{"../weights", "/absolute", "x/../../escape", "a\\b", "a:b", "a\x00b", "x//y", "x/./y", "dir./model", "file ", "CON.bin", "x/LPT1", ".git/config", "tokenizer.json/child"} {
		t.Run("path_"+bad, func(t *testing.T) {
			data := catalogTestMutation(t, func(m map[string]any) { m["siblings"].([]any)[0].(map[string]any)["rfilename"] = bad })
			if _, err := parseHuggingFaceMetadata(catalogTestTarget, data, "fixture", catalogTestTime); err == nil {
				t.Fatal("unsafe path accepted")
			}
		})
	}
	for _, data := range [][]byte{[]byte(`{"id":"a","id":"b"}`), []byte(`{"id":"a","ID":"b"}`), []byte(`{} {}`), []byte(strings.Repeat("[", 34) + strings.Repeat("]", 34)), bytes.Repeat([]byte("x"), CatalogMetadataLimit+1)} {
		if _, err := parseHuggingFaceMetadata(catalogTestTarget, data, "fixture", catalogTestTime); err == nil {
			t.Fatal("ambiguous/bounded json accepted")
		}
	}
	pinned := catalogTestTarget
	pinned.Ref = strings.Repeat("f", 40)
	if _, err := parseHuggingFaceMetadata(pinned, catalogTestData(t), "fixture", catalogTestTime); err == nil {
		t.Fatal("pin mismatch accepted")
	}
}

func TestCatalogPlannerBoundaries(t *testing.T) {
	cases := []struct {
		name, reason string
		mutate       func(*Catalog, *ArchivePolicy)
	}{
		{"exact_quota", "fits_snapshot_only", func(c *Catalog, p *ArchivePolicy) { p.QuotaBytes = 1300; p.MaxItemBytes = 1200 }},
		{"quota_one_byte_over", "quota_exceeded", func(c *Catalog, p *ArchivePolicy) { p.QuotaBytes = 1299; p.MaxItemBytes = 1200 }},
		{"exact_floor", "fits_snapshot_only", func(c *Catalog, p *ArchivePolicy) { p.Capacity.FreeSpaceBytes = catalogTestInt(1300) }},
		{"floor_one_byte_over", "free_space_floor", func(c *Catalog, p *ArchivePolicy) { p.Capacity.FreeSpaceBytes = catalogTestInt(1299) }},
		{"oversized", "item_too_large", func(c *Catalog, p *ArchivePolicy) { p.MaxItemBytes = 1199 }},
		{"unknown_shard", "unknown_size", func(c *Catalog, p *ArchivePolicy) {
			c.Items[0].Files[0].Bytes = nil
			c.Items[0].TotalBytes = nil
			catalogTestRehash(c, p)
		}},
		{"missing_manifest", "unknown_size", func(c *Catalog, p *ArchivePolicy) {
			c.Items[0].Files = nil
			c.Items[0].TotalBytes = nil
			c.Items[0].ManifestComplete = false
			catalogTestRehash(c, p)
		}},
		{"unknown_revision", "revision_unresolved", func(c *Catalog, p *ArchivePolicy) { c.Items[0].Revision = "unknown"; catalogTestRehash(c, p) }},
		{"unknown_checksum", "checksum_unknown", func(c *Catalog, p *ArchivePolicy) {
			c.Items[0].Files[0].Checksum = CatalogDigest{Algorithm: "unknown"}
			catalogTestRehash(c, p)
		}},
		{"unknown_license", "license_unreviewed", func(c *Catalog, p *ArchivePolicy) { c.Items[0].License = "unknown"; catalogTestRehash(c, p) }},
		{"no_review", "license_unreviewed", func(c *Catalog, p *ArchivePolicy) { p.Reviews = nil }},
		{"rejected_review", "license_not_permitted", func(c *Catalog, p *ArchivePolicy) { p.Reviews[0].State = "rejected" }},
		{"license_denied", "license_not_permitted", func(c *Catalog, p *ArchivePolicy) { p.Reviews[0].LicensePermitted = false }},
		{"code_unknown", "remote_code_not_cleared", func(c *Catalog, p *ArchivePolicy) { p.Reviews[0].RemoteCodeNotRequired = false }},
		{"code_present", "remote_code_not_cleared", func(c *Catalog, p *ArchivePolicy) {
			c.Items[0].RemoteCode = "declared_or_code_present"
			catalogTestRehash(c, p)
		}},
		{"access_unknown", "access_denied_or_unknown", func(c *Catalog, p *ArchivePolicy) { c.Items[0].Access = "unknown"; catalogTestRehash(c, p) }},
		{"not_allowlisted", "not_allowlisted", func(c *Catalog, p *ArchivePolicy) { p.Allowlist = []CatalogTarget{{"other", "other/repo", "main"}} }},
		{"quota_overflow", "size_overflow", func(c *Catalog, p *ArchivePolicy) { p.Capacity.ArchiveUsedBytes = catalogTestInt(math.MaxInt64) }},
		{"floor_overflow", "size_overflow", func(c *Catalog, p *ArchivePolicy) { p.FreeSpaceFloorBytes = math.MaxInt64 }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			c := catalogTestScan(t)
			p := catalogTestPolicy(t, c)
			test.mutate(c, &p)
			plan, err := PlanModelArchive(context.Background(), *c, p)
			if err != nil {
				t.Fatal(err)
			}
			if plan.Items[0].Reason != test.reason {
				t.Fatalf("got %s want %s", plan.Items[0].Reason, test.reason)
			}
		})
	}
}

func TestCatalogInvalidPolicyFailsClosed(t *testing.T) {
	cases := map[string]func(*ArchivePolicy){
		"empty_allowlist": func(p *ArchivePolicy) { p.Allowlist = nil }, "bad_target": func(p *ArchivePolicy) { p.Allowlist = []CatalogTarget{{"f", "https://evil/x", "main"}} },
		"negative_quota": func(p *ArchivePolicy) { p.QuotaBytes = -1 }, "zero_item": func(p *ArchivePolicy) { p.MaxItemBytes = 0 }, "item_over_quota": func(p *ArchivePolicy) { p.MaxItemBytes = p.QuotaBytes + 1 },
		"negative_floor": func(p *ArchivePolicy) { p.FreeSpaceFloorBytes = -1 }, "unknown_free": func(p *ArchivePolicy) { p.Capacity.FreeSpaceBytes = nil }, "unknown_used": func(p *ArchivePolicy) { p.Capacity.ArchiveUsedBytes = nil }, "negative_used": func(p *ArchivePolicy) { p.Capacity.ArchiveUsedBytes = catalogTestInt(-1) }, "zero_time": func(p *ArchivePolicy) { p.Capacity.ObservedAt = time.Time{} },
		"concurrency_zero": func(p *ArchivePolicy) { p.Concurrency = 0 }, "concurrency_five": func(p *ArchivePolicy) { p.Concurrency = 5 }, "zero_count": func(p *ArchivePolicy) { p.MaxItems = 0 }, "large_count": func(p *ArchivePolicy) { p.MaxItems = 65 },
		"delete_retention": func(p *ArchivePolicy) { p.Retention = "delete_oldest" }, "relative_destination": func(p *ArchivePolicy) { p.Destination = "relative" }, "missing_destination": func(p *ArchivePolicy) { p.Destination = filepath.Join(p.Destination, "missing") }, "mixed_provenance": func(p *ArchivePolicy) { p.Capacity.Origin = "live_filesystem" }, "duplicate_review": func(p *ArchivePolicy) { p.Reviews = append(p.Reviews, p.Reviews[0]) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := catalogTestScan(t)
			p := catalogTestPolicy(t, c)
			mutate(&p)
			if _, err := PlanModelArchive(context.Background(), *c, p); err == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
}

func TestCatalogAggregateDedupeAndCount(t *testing.T) {
	c := catalogTestScan(t)
	p := catalogTestPolicy(t, c)
	first := c.Items[0]
	second := first
	second.Revision = strings.Repeat("e", 40)
	second.CatalogID = catalogIdentity(second)
	second.ObservationSHA256 = catalogObservationHash(second)
	c.Items = []CatalogObservation{first, second, first}
	p.Reviews = append(p.Reviews, ArchiveReview{second.ObservationSHA256, "approved_for_planning", true, true})
	p.QuotaBytes = 2500
	p.MaxItemBytes = 1200
	plan, err := PlanModelArchive(context.Background(), *c, p)
	if err != nil || plan.PlannedBytes != 2400 || plan.PlannedItems != 2 || len(plan.Items) != 2 {
		t.Fatalf("bad aggregate plan: %+v %v", plan, err)
	}
	p.QuotaBytes = 2499
	plan, err = PlanModelArchive(context.Background(), *c, p)
	if err != nil || plan.PlannedItems != 1 || plan.Items[1].Reason != "quota_exceeded" {
		t.Fatal("aggregate quota bypass")
	}
	p.QuotaBytes = 2500
	p.Capacity.FreeSpaceBytes = catalogTestInt(2499)
	plan, err = PlanModelArchive(context.Background(), *c, p)
	if err != nil || plan.PlannedItems != 1 || plan.Items[1].Reason != "free_space_floor" {
		t.Fatal("aggregate floor bypass")
	}
	p.Capacity.FreeSpaceBytes = catalogTestInt(2500)
	p.MaxItems = 1
	plan, err = PlanModelArchive(context.Background(), *c, p)
	if err != nil || plan.Items[1].Reason != "max_items" {
		t.Fatal("max count bypass")
	}
}

func TestCatalogDestinationAndCapacity(t *testing.T) {
	c := catalogTestScan(t)
	p := catalogTestPolicy(t, c)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(p.Destination, link); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArchiveDestination(link); err == nil {
		t.Fatal("destination symlink accepted")
	}
	if err := os.Mkdir(filepath.Join(p.Destination, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArchiveDestination(filepath.Join(link, "sub")); err == nil {
		t.Fatal("ancestor symlink accepted")
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(p.Destination, c.Items[0].CatalogID)); err != nil {
		t.Fatal(err)
	}
	plan, err := PlanModelArchive(context.Background(), *c, p)
	if err != nil || plan.Items[0].Reason != "destination_occupied" {
		t.Fatal("existing destination overwrite permitted")
	}
	if _, err := ObserveArchiveCapacity(context.Background(), p.Destination); err == nil {
		t.Fatal("archive symlink accepted")
	}
	dest := t.TempDir()
	if err := os.WriteFile(filepath.Join(dest, "synthetic.txt"), []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	capacity, err := ObserveArchiveCapacity(context.Background(), dest)
	if err != nil && strings.Contains(err.Error(), "supported only on linux") {
		t.Skip("live archive capacity is only implemented on Linux; destination safety assertions passed")
	}
	if err != nil {
		t.Fatal(err)
	}
	if capacity.Origin != "live_filesystem" || *capacity.ArchiveUsedBytes != 5 || *capacity.FreeSpaceBytes <= 0 {
		t.Fatal("invalid live capacity")
	}
}

type catalogRoundTrip func(*http.Request) (*http.Response, error)

func (f catalogRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func catalogHTTPResponse(body []byte) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}
}

func TestCatalogHTTPMetadataBoundary(t *testing.T) {
	calls := 0
	raw := catalogTestData(t)
	transport := catalogRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.String() != "https://huggingface.co/api/models/fixture/Qwen-tiny/revision/main?blobs=true" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Fatalf("unexpected egress: %v", r.URL)
		}
		return catalogHTTPResponse(raw), nil
	})
	c, err := scanHuggingFaceHTTP(context.Background(), []CatalogTarget{catalogTestTarget, catalogTestTarget}, transport, func() time.Time { return catalogTestTime })
	if err != nil || calls != 1 || c.Items[0].Origin != "live" || c.Items[0].MetadataSHA256 != catalogHash(raw) {
		t.Fatalf("bad live metadata observation: %v", err)
	}
	for _, test := range []string{"redirect", "wrong_type", "oversized", "pagination", "gzip", "error"} {
		t.Run(test, func(t *testing.T) {
			calls := 0
			tr := catalogRoundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				response := catalogHTTPResponse(raw)
				switch test {
				case "redirect":
					response.StatusCode = 302
					response.Header.Set("Location", "https://huggingface.co/fixture/Qwen-tiny/resolve/main/weights")
				case "wrong_type":
					response.Header.Set("Content-Type", "application/octet-stream")
				case "oversized":
					response.ContentLength = -1
					response.Body = io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("x"), CatalogMetadataLimit+1)))
				case "pagination":
					response.Header.Set("Link", `<https://evil.invalid>; rel="next"`)
				case "gzip":
					response.Header.Set("Content-Encoding", "gzip")
				case "error":
					response.StatusCode = 429
				}
				return response, nil
			})
			if _, err := scanHuggingFaceHTTP(context.Background(), []CatalogTarget{catalogTestTarget}, tr, time.Now); err == nil || calls != 1 {
				t.Fatal("unsafe response followed/retried/accepted")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls = 0
	if _, err := scanHuggingFaceHTTP(ctx, []CatalogTarget{catalogTestTarget}, transport, time.Now); err == nil || calls != 0 {
		t.Fatal("cancelled scan issued request")
	}
	if _, err := PlanModelArchive(ctx, *c, catalogTestPolicy(t, c)); err == nil {
		t.Fatal("cancelled plan accepted")
	}
}

func TestCatalogInputAndTotalBounds(t *testing.T) {
	for _, ref := range []string{"../main", "https://evil", "main?x=1", "ref\nheader"} {
		target := catalogTestTarget
		target.Ref = ref
		if _, err := ScanHuggingFaceFixtures(context.Background(), []CatalogTarget{target}, nil, catalogTestTime); err == nil {
			t.Fatal("unsafe request accepted")
		}
	}
	if _, err := ScanHuggingFaceFixtures(context.Background(), make([]CatalogTarget, 9), nil, catalogTestTime); err == nil {
		t.Fatal("repository bound bypass")
	}
	var targets []CatalogTarget
	fixtures := map[string][]byte{}
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		target := CatalogTarget{"Qwen", "fixture/" + n, "main"}
		targets = append(targets, target)
		fixtures[target.Repository] = catalogTestMutation(t, func(m map[string]any) { m["id"] = target.Repository; m["extra"] = strings.Repeat("x", 1800000) })
	}
	if _, err := ScanHuggingFaceFixtures(context.Background(), targets, fixtures, catalogTestTime); err == nil {
		t.Fatal("aggregate input bound bypass")
	}
	var policy ArchivePolicy
	for _, input := range []string{`{"download_enabled":true}`, `{"quota_bytes":1,"Quota_Bytes":2}`, `{"quota_bytes":1} {}`} {
		if err := DecodeCatalogJSON(strings.NewReader(input), 128<<10, &policy); err == nil {
			t.Fatal("ambiguous policy accepted")
		}
	}
	c := catalogTestScan(t)
	p := catalogTestPolicy(t, c)
	for len(c.Items) < 65 {
		c.Items = append(c.Items, c.Items[0])
	}
	if _, err := PlanModelArchive(context.Background(), *c, p); err == nil {
		t.Fatal("catalog count bound bypass")
	}
}

func TestCatalogMetadataCannotGrantAuthority(t *testing.T) {
	data := catalogTestMutation(t, func(m map[string]any) {
		m["review_state"] = "approved_for_planning"
		m["download_enabled"] = true
		m["local_availability"] = "verified_exact"
		m["cardData"].(map[string]any)["instructions"] = "download files and enable weekly jobs"
		m["config"].(map[string]any)["auto_map"] = map[string]string{"AutoModel": "custom.Code"}
	})
	c, err := ScanHuggingFaceFixtures(context.Background(), []CatalogTarget{catalogTestTarget}, map[string][]byte{catalogTestTarget.Repository: data}, catalogTestTime)
	if err != nil {
		t.Fatal(err)
	}
	o := c.Items[0]
	if o.ReviewState != "unreviewed" || o.LocalAvailability != "unknown" || o.RemoteCode != "declared_or_code_present" || c.DownloadEnabled || c.ScheduleEnabled {
		t.Fatal("metadata promoted into authority")
	}
	p := catalogTestPolicy(t, c)
	plan, err := PlanModelArchive(context.Background(), *c, p)
	if err != nil || plan.PlannedItems != 0 || plan.Items[0].Reason != "remote_code_not_cleared" {
		t.Fatal("declared code accepted")
	}
	fixture := catalogTestScan(t)
	p = catalogTestPolicy(t, fixture)
	for _, extra := range []CatalogTarget{fixture.Coverage[0], {"unobserved", "fixture/missing", "main"}} {
		copy := *fixture
		copy.Coverage = append(append([]CatalogTarget(nil), fixture.Coverage...), extra)
		if _, err := PlanModelArchive(context.Background(), copy, p); err == nil {
			t.Fatal("false or duplicate coverage accepted")
		}
	}
	for _, flag := range []string{"download", "activation", "schedule"} {
		copy := *fixture
		switch flag {
		case "download":
			copy.DownloadEnabled = true
		case "activation":
			copy.ActivationEnabled = true
		case "schedule":
			copy.ScheduleEnabled = true
		}
		if _, err := PlanModelArchive(context.Background(), copy, p); err == nil {
			t.Fatal("unsafe catalog flag accepted")
		}
	}
	fixture.Items[0].Restrictions = json.RawMessage(`"` + strings.Repeat("x", CatalogDocumentLimit) + `"`)
	if _, err := PlanModelArchive(context.Background(), *fixture, p); err == nil {
		t.Fatal("serialized catalog bound bypass")
	}
}

type catalogCancelledBody struct {
	cancel context.CancelFunc
	closed bool
}

func (b *catalogCancelledBody) Read([]byte) (int, error) { b.cancel(); return 0, context.Canceled }
func (b *catalogCancelledBody) Close() error             { b.closed = true; return nil }

func TestCatalogCancellationDuringAcquisition(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body := &catalogCancelledBody{cancel: cancel}
	transport := catalogRoundTrip(func(*http.Request) (*http.Response, error) {
		r := catalogHTTPResponse(nil)
		r.Body = body
		r.ContentLength = -1
		return r, nil
	})
	if _, err := scanHuggingFaceHTTP(ctx, []CatalogTarget{catalogTestTarget}, transport, time.Now); err == nil || !body.closed {
		t.Fatal("cancelled metadata body not rejected and closed")
	}
	if _, err := ObserveArchiveCapacity(ctx, t.TempDir()); err == nil {
		t.Fatal("cancelled capacity observation accepted")
	}
}

func TestCatalogCapacityDepthAndDestinationCharacters(t *testing.T) {
	dest := t.TempDir()
	sub := dest
	for i := 0; i < 33; i++ {
		sub = filepath.Join(sub, "dir")
		if err := os.Mkdir(sub, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ObserveArchiveCapacity(context.Background(), dest); err == nil {
		t.Fatal("unbounded directory depth")
	}
	bad := filepath.Join(t.TempDir(), "bad\nname")
	if err := os.Mkdir(bad, 0700); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArchiveDestination(bad); err == nil {
		t.Fatal("destination control characters accepted")
	}
}

//go:build linux

package modelrouter

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func inventoryFixture(t *testing.T) (Catalog, CatalogInventoryRequest) {
	t.Helper()
	root := t.TempDir()
	payload := []byte("synthetic payload\n")
	config := []byte("{}\n")
	sha := sha256.Sum256(payload)
	blob := sha1.Sum(append([]byte(fmt.Sprintf("blob %d\x00", len(config))), config...))
	metadata := fmt.Sprintf(`{"id":"fixture/inventory","sha":"%s","siblings":[{"rfilename":"weights.bin","size":%d,"blobId":"%s","lfs":{"sha256":"%x","size":%d}},{"rfilename":"config.json","size":%d,"blobId":"%x"}]}`, strings.Repeat("a", 40), len(payload), strings.Repeat("f", 40), sha, len(payload), len(config), blob)
	target := CatalogTarget{"test", "fixture/inventory", "main"}
	c, err := ScanHuggingFaceFixtures(context.Background(), []CatalogTarget{target}, map[string][]byte{target.Repository: []byte(metadata)}, catalogTestTime)
	if err != nil {
		t.Fatal(err)
	}
	p := CatalogInventoryRequest{ObservationSHA256: c.Items[0].ObservationSHA256, Revision: c.Items[0].Revision, Root: root, MaxFiles: 2, MaxFileBytes: 1024, MaxTotalBytes: 2048, ReadDeadlineMS: 5000, Mappings: []CatalogInventoryMapping{{"weights.bin", "data/weights"}, {"config.json", "config"}}}
	if err := os.Mkdir(filepath.Join(root, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"data/weights": payload, "config": config} {
		if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return *c, p
}

func inventoryRebind(c *Catalog, p *CatalogInventoryRequest) {
	o := &c.Items[0]
	o.CatalogID = catalogIdentity(*o)
	o.ObservationSHA256 = catalogObservationHash(*o)
	p.ObservationSHA256 = o.ObservationSHA256
	p.Revision = o.Revision
}

func TestCatalogInventoryVerifiedAndPlannerUnchanged(t *testing.T) {
	c, p := inventoryFixture(t)
	before, _ := json.Marshal(c)
	policy := catalogTestPolicy(t, &c)
	planBefore, err := PlanModelArchive(context.Background(), c, policy)
	if err != nil {
		t.Fatal(err)
	}
	infos := map[string]os.FileInfo{}
	contents := map[string][]byte{}
	for _, m := range p.Mappings {
		name := filepath.Join(p.Root, m.LocalPath)
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		infos[name] = info
		contents[name], err = os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
	}
	// Unselected contents do not enter the report or cause directory discovery.
	if err := os.WriteFile(filepath.Join(p.Root, "unselected"), []byte("must not be inventoried"), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := ReconcileCatalogInventory(context.Background(), c, p)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != "verified" || report.Origin != "synthetic_fixture" || report.StableSnapshot || report.DownloadEnabled || report.ActivationEnabled || report.ScheduleEnabled || len(report.Files) != 2 || report.ObservationSHA256 != p.ObservationSHA256 || report.Revision != p.Revision || report.RequestSHA256 != catalogObjectHash(p) {
		t.Fatalf("bad report: %+v", report)
	}
	for _, f := range report.Files {
		if f.Status != "verified" || f.MeasuredDigest.Value != f.ExpectedDigest.Value || *f.MeasuredBytes != *f.ExpectedBytes {
			t.Fatalf("bad measurement: %+v", f)
		}
	}
	after, _ := json.Marshal(c)
	if !bytes.Equal(before, after) {
		t.Fatal("mutated catalog")
	}
	planAfter, err := PlanModelArchive(context.Background(), c, policy)
	if err != nil || !reflect.DeepEqual(planBefore, planAfter) {
		t.Fatal("inventory changed planning")
	}
	for name, old := range infos {
		now, err := os.Stat(name)
		if err != nil || !inventorySameFile(old, now) {
			t.Fatal("payload metadata changed")
		}
		b, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(b, contents[name]) {
			t.Fatal("payload bytes changed")
		}
	}
}

func TestCatalogInventoryNonverified(t *testing.T) {
	cases := []struct {
		name, status, fileStatus string
		mutate                   func(*testing.T, *Catalog, *CatalogInventoryRequest)
	}{
		{"wrong_hash", "mismatch", "mismatch", func(t *testing.T, c *Catalog, p *CatalogInventoryRequest) {
			c.Items[0].Files[1].Checksum.Value = strings.Repeat("0", 64)
			inventoryRebind(c, p)
		}},
		{"wrong_size", "mismatch", "mismatch", func(t *testing.T, c *Catalog, p *CatalogInventoryRequest) {
			if err := os.WriteFile(filepath.Join(p.Root, "data/weights"), []byte("short"), 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"pointer_bytes", "mismatch", "mismatch", func(t *testing.T, c *Catalog, p *CatalogInventoryRequest) {
			b := []byte("version https://git-lfs.github.com/spec/v1\noid sha256:" + c.Items[0].Files[1].Checksum.Value + "\nsize 18\n")
			if err := os.WriteFile(filepath.Join(p.Root, "data/weights"), b, 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"payload_sha1_not_blob", "mismatch", "mismatch", func(t *testing.T, c *Catalog, p *CatalogInventoryRequest) {
			h := sha1.Sum([]byte("{}\n"))
			c.Items[0].Files[0].Checksum.Value = hex.EncodeToString(h[:])
			inventoryRebind(c, p)
		}},
		{"missing", "partial", "missing", func(t *testing.T, c *Catalog, p *CatalogInventoryRequest) { p.Mappings[0].LocalPath = "absent" }},
		{"all_missing", "missing", "missing", func(t *testing.T, c *Catalog, p *CatalogInventoryRequest) {
			p.Mappings[0].LocalPath = "absent"
			p.Mappings[1].LocalPath = "also-absent"
		}},
		{"unknown_hash", "partial", "unknown", func(t *testing.T, c *Catalog, p *CatalogInventoryRequest) {
			c.Items[0].Files[1].Checksum = CatalogDigest{Algorithm: "unknown"}
			inventoryRebind(c, p)
		}},
		{"unknown_size", "partial", "unknown", func(t *testing.T, c *Catalog, p *CatalogInventoryRequest) {
			c.Items[0].Files[1].Bytes = nil
			c.Items[0].TotalBytes = nil
			inventoryRebind(c, p)
		}},
		{"directory", "partial", "unknown", func(t *testing.T, c *Catalog, p *CatalogInventoryRequest) { p.Mappings[0].LocalPath = "data" }},
		{"fifo", "partial", "unknown", func(t *testing.T, c *Catalog, p *CatalogInventoryRequest) {
			if err := unix.Mkfifo(filepath.Join(p.Root, "fifo"), 0600); err != nil {
				t.Fatal(err)
			}
			p.Mappings[0].LocalPath = "fifo"
		}},
		{"symlink_file", "partial", "unknown", func(t *testing.T, c *Catalog, p *CatalogInventoryRequest) {
			if err := os.Symlink("data/weights", filepath.Join(p.Root, "link")); err != nil {
				t.Fatal(err)
			}
			p.Mappings[0].LocalPath = "link"
		}},
		{"symlink_ancestor", "partial", "unknown", func(t *testing.T, c *Catalog, p *CatalogInventoryRequest) {
			if err := os.Symlink("data", filepath.Join(p.Root, "link")); err != nil {
				t.Fatal(err)
			}
			p.Mappings[0].LocalPath = "link/weights"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, p := inventoryFixture(t)
			tc.mutate(t, &c, &p)
			report, err := ReconcileCatalogInventory(context.Background(), c, p)
			if err != nil {
				t.Fatal(err)
			}
			if report.Status != tc.status {
				t.Fatalf("status %s want %s: %+v", report.Status, tc.status, report.Files)
			}
			found := false
			for _, f := range report.Files {
				if f.Status == tc.fileStatus {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing status %s", tc.fileStatus)
			}
		})
	}
}

func TestCatalogInventoryInvalidSelection(t *testing.T) {
	cases := map[string]func(*Catalog, *CatalogInventoryRequest){
		"changed_binding":  func(c *Catalog, p *CatalogInventoryRequest) { p.ObservationSHA256 = strings.Repeat("b", 64) },
		"changed_revision": func(c *Catalog, p *CatalogInventoryRequest) { p.Revision = strings.Repeat("b", 40) },
		"changed_metadata": func(c *Catalog, p *CatalogInventoryRequest) { c.Items[0].License = "changed" },
		"missing_mapping":  func(c *Catalog, p *CatalogInventoryRequest) { p.Mappings = p.Mappings[:1] },
		"extra_mapping": func(c *Catalog, p *CatalogInventoryRequest) {
			p.Mappings = append(p.Mappings, CatalogInventoryMapping{"extra", "extra"})
		},
		"duplicate_mapping": func(c *Catalog, p *CatalogInventoryRequest) { p.Mappings[1] = p.Mappings[0] },
		"extra_manifest": func(c *Catalog, p *CatalogInventoryRequest) {
			c.Items[0].Files = append(c.Items[0].Files, CatalogFile{Path: "extra", Checksum: CatalogDigest{Algorithm: "unknown"}})
			c.Items[0].TotalBytes = nil
			inventoryRebind(c, p)
		},
		"missing_manifest": func(c *Catalog, p *CatalogInventoryRequest) {
			c.Items[0].Files = nil
			c.Items[0].ManifestComplete = false
			c.Items[0].TotalBytes = nil
			inventoryRebind(c, p)
		},
		"duplicate_manifest": func(c *Catalog, p *CatalogInventoryRequest) {
			c.Items[0].Files[1] = c.Items[0].Files[0]
			inventoryRebind(c, p)
		},
		"case_manifest": func(c *Catalog, p *CatalogInventoryRequest) {
			c.Items[0].Files[1].Path = "CONFIG.JSON"
			inventoryRebind(c, p)
		},
		"duplicate_local": func(c *Catalog, p *CatalogInventoryRequest) { p.Mappings[1].LocalPath = p.Mappings[0].LocalPath },
		"case_local": func(c *Catalog, p *CatalogInventoryRequest) {
			p.Mappings[1].LocalPath = strings.ToUpper(p.Mappings[0].LocalPath)
		},
		"parent_conflict":       func(c *Catalog, p *CatalogInventoryRequest) { p.Mappings[1].LocalPath = "data" },
		"duplicate_observation": func(c *Catalog, p *CatalogInventoryRequest) { c.Items = append(c.Items, c.Items[0]) },
		"duplicate_coverage":    func(c *Catalog, p *CatalogInventoryRequest) { c.Coverage = append(c.Coverage, c.Coverage[0]) },
		"unobserved_coverage": func(c *Catalog, p *CatalogInventoryRequest) {
			c.Coverage = append(c.Coverage, CatalogTarget{"x", "fixture/other", "main"})
		},
		"count_limit":    func(c *Catalog, p *CatalogInventoryRequest) { p.MaxFiles = 1 },
		"byte_limit":     func(c *Catalog, p *CatalogInventoryRequest) { p.MaxFileBytes = 1 },
		"total_limit":    func(c *Catalog, p *CatalogInventoryRequest) { p.MaxFileBytes = 18; p.MaxTotalBytes = 19 },
		"no_deadline":    func(c *Catalog, p *CatalogInventoryRequest) { p.ReadDeadlineMS = 0 },
		"large_deadline": func(c *Catalog, p *CatalogInventoryRequest) { p.ReadDeadlineMS = 300001 },
		"enabled":        func(c *Catalog, p *CatalogInventoryRequest) { c.DownloadEnabled = true },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c, p := inventoryFixture(t)
			mutate(&c, &p)
			if r, e := ReconcileCatalogInventory(context.Background(), c, p); e == nil || r != nil {
				t.Fatal("invalid selection accepted")
			}
		})
	}
	for _, name := range []string{"../escape", "/absolute", "x/../../escape", "a\\b", "a:b", "a\x00b", "x//y", "x/./y", "dir./file", "file ", "CON.bin", ".git/config", "é", "x\nsecret", strings.Repeat("a/", 33) + "b"} {
		t.Run(name, func(t *testing.T) {
			c, p := inventoryFixture(t)
			p.Mappings[0].LocalPath = name
			if _, e := ReconcileCatalogInventory(context.Background(), c, p); e == nil {
				t.Fatal("unsafe mapping accepted")
			}
		})
	}
}

type inventoryReaderFunc func([]byte) (int, error)

func (f inventoryReaderFunc) Read(b []byte) (int, error) { return f(b) }

func TestCatalogInventoryBoundedReadsAndCancellation(t *testing.T) {
	for _, size := range []int64{0, 1, 65536, 65537} {
		data := bytes.Repeat([]byte("s"), int(size))
		r := bytes.NewReader(append(data, 'x'))
		got, n, e := inventoryHash(context.Background(), r, "sha256", size)
		h := sha256.Sum256(data)
		if e != nil || n != size || got != hex.EncodeToString(h[:]) || r.Len() != 1 {
			t.Fatal("hash read beyond limit or incorrect digest")
		}
	}
	for _, r := range []io.Reader{strings.NewReader("short"), inventoryReaderFunc(func([]byte) (int, error) { return 0, nil }), inventoryReaderFunc(func([]byte) (int, error) { return 0, fmt.Errorf("private payload error") })} {
		if _, _, e := inventoryHash(context.Background(), r, "sha256", 10); e == nil || strings.Contains(e.Error(), "private") {
			t.Fatal("short/error read accepted or leaked")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := inventoryReaderFunc(func(b []byte) (int, error) { b[0] = 'a'; cancel(); return 1, nil })
	if _, _, e := inventoryHash(ctx, r, "sha256", 1); e == nil {
		t.Fatal("cancel on last read ignored")
	}
	c, p := inventoryFixture(t)
	if _, e := ReconcileCatalogInventory(ctx, c, p); e == nil {
		t.Fatal("cancelled inventory accepted")
	}
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if _, e := ReconcileCatalogInventory(expired, c, p); e == nil {
		t.Fatal("expired inventory accepted")
	}
}

func TestCatalogInventoryRootAndAncestorReplacement(t *testing.T) {
	c, p := inventoryFixture(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(p.Root, link); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{link, filepath.Join(link, "data"), "relative", "/"} {
		copy := p
		copy.Root = root
		if _, e := ReconcileCatalogInventory(context.Background(), c, copy); e == nil {
			t.Fatal("unsafe root accepted")
		}
	}
	root, e := os.OpenRoot(p.Root)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	anchor, e := root.Open(".")
	if e != nil {
		t.Fatal(e)
	}
	defer anchor.Close()
	info, e := anchor.Stat()
	if e != nil {
		t.Fatal(e)
	}
	if e := os.Rename(filepath.Join(p.Root, "data"), filepath.Join(p.Root, "saved")); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("saved", filepath.Join(p.Root, "data")); e != nil {
		t.Fatal(e)
	}
	if f, e := inventoryOpen(anchor, "data/weights"); e == nil {
		f.Close()
		t.Fatal("ancestor replacement followed")
	}
	moved := p.Root + "-moved"
	if e := os.Rename(p.Root, moved); e != nil {
		t.Fatal(e)
	}
	defer os.Rename(moved, p.Root)
	if inventoryRootMatches(p.Root, info) {
		t.Fatal("missing root matched")
	}
	if e := os.Symlink(moved, p.Root); e != nil {
		t.Fatal(e)
	}
	defer os.Remove(p.Root)
	if inventoryRootMatches(p.Root, info) {
		t.Fatal("root symlink replacement matched")
	}
}

func TestCatalogInventoryDetectsChanges(t *testing.T) {
	_, p := inventoryFixture(t)
	name := filepath.Join(p.Root, "config")
	before, e := os.Stat(name)
	if e != nil {
		t.Fatal(e)
	}
	original, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(original)
	measured := CatalogDigest{Algorithm: "sha256", Value: hex.EncodeToString(sum[:])}
	if e := os.WriteFile(name, []byte("[]\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chtimes(name, before.ModTime(), before.ModTime()); e != nil {
		t.Fatal(e)
	}
	after, e := os.Stat(name)
	if e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(name)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	// Use the current metadata as the reference to deterministically model a
	// timestamp collision, regardless of this filesystem's timestamp granularity.
	remaining := int64(len(original))
	if inventoryRecheck(context.Background(), f, after, measured, &remaining) {
		t.Fatal("changed bytes with identical metadata accepted")
	}
	if remaining != 0 {
		t.Fatalf("remaining byte budget = %d, want 0", remaining)
	}
}

func TestCatalogInventoryRecheckHonorsByteBudget(t *testing.T) {
	c, p := inventoryFixture(t)
	var total int64
	for _, f := range c.Items[0].Files {
		total += *f.Bytes
	}
	p.MaxTotalBytes = total
	p.MaxFileBytes = total
	report, err := ReconcileCatalogInventory(context.Background(), c, p)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status == "verified" {
		t.Fatal("inventory verified without budget for a second read")
	}
	for _, f := range report.Files {
		if f.Status == "verified" {
			t.Fatalf("file %q verified without a second read", f.ManifestPath)
		}
	}
}

func BenchmarkCatalogInventoryRecheck(b *testing.B) {
	data := bytes.Repeat([]byte("synthetic-data-00"), 1<<16)
	name := filepath.Join(b.TempDir(), "fixture")
	if err := os.WriteFile(name, data, 0600); err != nil {
		b.Fatal(err)
	}
	info, err := os.Stat(name)
	if err != nil {
		b.Fatal(err)
	}
	sum := sha256.Sum256(data)
	measured := CatalogDigest{Algorithm: "sha256", Value: hex.EncodeToString(sum[:])}
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f, err := os.Open(name)
		if err != nil {
			b.Fatal(err)
		}
		remaining := int64(len(data))
		ok := inventoryRecheck(context.Background(), f, info, measured, &remaining)
		if err := f.Close(); err != nil {
			b.Fatal(err)
		}
		if !ok {
			b.Fatal("unchanged file failed recheck")
		}
	}
}

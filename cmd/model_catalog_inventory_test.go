//go:build linux

package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

func TestModelCatalogInventoryCLI(t *testing.T) {
	root := t.TempDir()
	inputs := t.TempDir()
	payload := []byte("explicit synthetic bytes")
	if err := os.WriteFile(filepath.Join(root, "selected"), payload, 0600); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(payload)
	target := modelrouter.CatalogTarget{Family: "fixture", Repository: "fixture/custody", Ref: "main"}
	metadata := fmt.Sprintf(`{"id":"fixture/custody","sha":"%s","siblings":[{"rfilename":"weights","size":%d,"lfs":{"size":%d,"sha256":"%x"}}]}`, strings.Repeat("a", 40), len(payload), len(payload), h)
	catalog, err := modelrouter.ScanHuggingFaceFixtures(context.Background(), []modelrouter.CatalogTarget{target}, map[string][]byte{target.Repository: []byte(metadata)}, time.Date(2026, 9, 23, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	selection := modelrouter.CatalogInventoryRequest{ObservationSHA256: catalog.Items[0].ObservationSHA256, Revision: catalog.Items[0].Revision, Root: root, MaxFiles: 1, MaxFileBytes: 1024, MaxTotalBytes: 1024, ReadDeadlineMS: 5000, Mappings: []modelrouter.CatalogInventoryMapping{{ManifestPath: "weights", LocalPath: "selected"}}}
	catalogName := filepath.Join(inputs, "catalog.json")
	selectionName := filepath.Join(inputs, "selection.json")
	catalogCommandTestWrite(t, catalogName, catalog)
	catalogCommandTestWrite(t, selectionName, selection)
	args := []string{"verify", "--catalog", catalogName, "--selection", selectionName}
	output, err := catalogCommandTestRun(t, args...)
	if err != nil {
		t.Fatal(err)
	}
	var report modelrouter.CatalogInventory
	if err := json.Unmarshal(output, &report); err != nil {
		t.Fatal(err)
	}
	if report.Status != "verified" || report.Origin != "synthetic_fixture" || report.StableSnapshot || report.DownloadEnabled || report.ActivationEnabled || report.ScheduleEnabled || report.Files[0].MeasuredDigest.Value != fmt.Sprintf("%x", h) {
		t.Fatalf("bad report: %s", output)
	}
	// Missing bytes must still produce parseable evidence plus a failing exit.
	selection.Mappings[0].LocalPath = "missing"
	catalogCommandTestWrite(t, selectionName, selection)
	output, err = catalogCommandTestRun(t, args...)
	if err == nil || json.Unmarshal(output, &report) != nil || report.Status != "missing" {
		t.Fatalf("ambiguous nonverified result: %s %v", output, err)
	}
	selection.Mappings[0].LocalPath = "selected"
	catalogCommandTestWrite(t, selectionName, selection)
	raw, e := os.ReadFile(selectionName)
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{
		append(append([]byte(nil), raw...), []byte(" {}")...),
		bytes.Replace(raw, []byte(`"max_files":1`), []byte(`"max_files":1,"MAX_FILES":2`), 1),
		bytes.Replace(raw, []byte(`"max_files":1`), []byte(`"max_files":1,"download_enabled":true`), 1),
		bytes.Repeat([]byte(" "), (128<<10)+1),
	} {
		if e := os.WriteFile(selectionName, bad, 0600); e != nil {
			t.Fatal(e)
		}
		out, e := catalogCommandTestRun(t, args...)
		if e == nil || len(out) != 0 {
			t.Fatal("invalid json yielded report or success")
		}
	}
	catalogCommandTestWrite(t, selectionName, selection)
	for _, flag := range []string{"--live", "--download", "--schedule", "--activate", "--overwrite", "--inference"} {
		if _, e := catalogCommandTestRun(t, append(append([]string(nil), args...), flag)...); e == nil {
			t.Fatal("unsafe flag accepted")
		}
	}
	data, e := os.ReadFile(filepath.Join(root, "selected"))
	if e != nil || !bytes.Equal(data, payload) {
		t.Fatal("CLI changed payload")
	}
	entries, e := os.ReadDir(root)
	if e != nil || len(entries) != 1 {
		t.Fatal("CLI wrote payload root")
	}
}

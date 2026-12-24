package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

func catalogCommandTestRun(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	command := newModelCatalogCommand()
	var out bytes.Buffer
	command.SetOut(&out)
	command.SetErr(io.Discard)
	command.SetArgs(args)
	err := command.Execute()
	return out.Bytes(), err
}
func catalogCommandTestWrite(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestModelCatalogCLIEndToEndZeroPayload(t *testing.T) {
	fixtures, err := filepath.Abs("../pkg/modelrouter/testdata/catalog")
	if err != nil {
		t.Fatal(err)
	}
	scan, err := catalogCommandTestRun(t, "scan", "--request", filepath.Join(fixtures, "request.json"), "--fixtures", fixtures)
	if err != nil {
		t.Fatal(err)
	}
	var catalog modelrouter.Catalog
	if err := json.Unmarshal(scan, &catalog); err != nil {
		t.Fatal(err)
	}
	if len(catalog.Items) != 4 || !catalog.DryRun || catalog.DownloadEnabled || catalog.ScheduleEnabled || catalog.ActivationEnabled {
		t.Fatal("incorrect scan flags or coverage")
	}
	repeated, err := catalogCommandTestRun(t, "scan", "--request", filepath.Join(fixtures, "request.json"), "--fixtures", fixtures)
	if err != nil || !bytes.Equal(scan, repeated) {
		t.Fatal("CLI scan not reproducible")
	}
	dest := t.TempDir()
	inputs := t.TempDir()
	used, free := int64(0), int64(20000)
	p := modelrouter.ArchivePolicy{Allowlist: catalog.Coverage, QuotaBytes: 10000, FreeSpaceFloorBytes: 100, MaxItemBytes: 5000, MaxItems: 4, Concurrency: 1, Destination: dest, Retention: "retain_all", Capacity: modelrouter.ArchiveCapacity{ArchiveUsedBytes: &used, FreeSpaceBytes: &free, ObservedAt: time.Date(2026, 9, 16, 0, 0, 0, 0, time.UTC), Origin: "synthetic"}}
	for _, item := range catalog.Items {
		p.Reviews = append(p.Reviews, modelrouter.ArchiveReview{ObservationSHA256: item.ObservationSHA256, State: "approved_for_planning", LicensePermitted: true, RemoteCodeNotRequired: true})
	}
	catalogName := filepath.Join(inputs, "catalog.json")
	policyName := filepath.Join(inputs, "policy.json")
	if err := os.WriteFile(catalogName, scan, 0600); err != nil {
		t.Fatal(err)
	}
	catalogCommandTestWrite(t, policyName, p)
	before, err := os.ReadDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	planData, err := catalogCommandTestRun(t, "plan", "--catalog", catalogName, "--policy", policyName)
	if err != nil {
		t.Fatal(err)
	}
	var plan modelrouter.ArchivePlan
	if err := json.Unmarshal(planData, &plan); err != nil {
		t.Fatal(err)
	}
	if plan.PlannedBytes != 1200 || plan.PlannedItems != 1 || !plan.DryRun || plan.DownloadEnabled || plan.ActivationEnabled || plan.ScheduleEnabled {
		t.Fatal("incorrect archive plan")
	}
	again, err := catalogCommandTestRun(t, "plan", "--catalog", catalogName, "--policy", policyName)
	if err != nil || !bytes.Equal(planData, again) {
		t.Fatal("CLI plan not reproducible")
	}
	after, err := os.ReadDir(dest)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("CLI changed destination")
	}
	p.Reviews = nil
	catalogCommandTestWrite(t, policyName, p)
	denied, err := catalogCommandTestRun(t, "plan", "--catalog", catalogName, "--policy", policyName)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(denied, &plan); err != nil || plan.PlannedItems != 0 {
		t.Fatal("CLI invented review approval")
	}
}

func TestModelCatalogCLIRejectsModesAndActivation(t *testing.T) {
	fixtures, err := filepath.Abs("../pkg/modelrouter/testdata/catalog")
	if err != nil {
		t.Fatal(err)
	}
	request := filepath.Join(fixtures, "request.json")
	for _, args := range [][]string{
		{"scan", "--request", request},
		{"scan", "--request", request, "--fixtures", fixtures, "--live"},
		{"scan", "--request", request, "--download"},
		{"scan", "--request", request, "--schedule"},
		{"download"}, {"activate"}, {"schedule"},
	} {
		if out, err := catalogCommandTestRun(t, args...); err == nil {
			t.Fatalf("unsupported invocation accepted: %v %s", args, out)
		}
	}
	var input catalogScanRequest
	raw, err := os.ReadFile(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	input.FixtureFiles[input.Targets[0].Repository] = "../qwen.json"
	bad := filepath.Join(t.TempDir(), "request.json")
	catalogCommandTestWrite(t, bad, input)
	if _, err := catalogCommandTestRun(t, "scan", "--request", bad, "--fixtures", fixtures); err == nil {
		t.Fatal("fixture traversal accepted")
	}
}

type catalogFailWriter struct{}

func (catalogFailWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

type catalogShortWriter struct{}

func (catalogShortWriter) Write([]byte) (int, error) { return 0, nil }

func TestModelCatalogCLIInputAndOutputBounds(t *testing.T) {
	if err := writeModelCatalogJSON(io.Discard, bytes.Repeat([]byte("x"), modelrouter.CatalogDocumentLimit)); err == nil {
		t.Fatal("serialized output bound bypass")
	}
	if err := writeModelCatalogJSON(catalogShortWriter{}, map[string]int{"a": 1}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("lost short output error")
	}
	if err := writeModelCatalogJSON(catalogFailWriter{}, map[string]int{"a": 1}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("lost output error")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "input.json")
	if err := os.WriteFile(file, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	var v any
	if err := readModelCatalogJSON(link, 64<<10, &v); err == nil {
		t.Fatal("input symlink accepted")
	}
	if err := readModelCatalogJSON(dir, 64<<10, &v); err == nil {
		t.Fatal("input directory accepted")
	}
	if err := os.WriteFile(file, bytes.Repeat([]byte("x"), (64<<10)+1), 0600); err != nil {
		t.Fatal(err)
	}
	if err := readModelCatalogJSON(file, 64<<10, &v); err == nil {
		t.Fatal("oversized request accepted")
	}
}

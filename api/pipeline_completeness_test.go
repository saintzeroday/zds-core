package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/scanner"
	"github.com/saintzeroday/zds-core/store"
)

func pipelineTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pipeline.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &Server{db: db, jobs: NewPersistentJobTracker(db)}, path
}

func pipelineStartJob(t *testing.T, tracker *JobTracker, jobType, target string) string {
	t.Helper()
	id, err := tracker.Start(jobType, target)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func pipelineFixtureRunners(calls *[3]int) pipelineScanners {
	now := time.Now()
	asset := model.Asset{Context: "internal", IPAddress: "192.0.2.1", Hostname: "fixture", FirstSeen: now, LastSeen: now}
	scan := func(tool string) *model.ScanRun {
		return &model.ScanRun{Tool: tool, Target: asset.IPAddress, Status: "completed", StartTime: now, EndTime: now}
	}
	return pipelineScanners{
		discover: func(string, string, ...bool) (*model.ScanRun, []model.Asset, error) {
			calls[0]++
			return scan("discovery"), []model.Asset{asset}, nil
		},
		portscan: func(string, string, string, ...bool) (*model.ScanRun, []scanner.PortScanResult, error) {
			calls[1]++
			return scan("portscan"), []scanner.PortScanResult{{Asset: asset, Findings: []model.Finding{{Scanner: "nmap", Title: "Synthetic service", Port: 443, Protocol: "tcp", Severity: "info", DiscoveredAt: now}}}}, nil
		},
		enrich: func(string, string, string, bool) (*model.ScanRun, *scanner.SystemInfo, []scanner.InstalledProgram, error) {
			calls[2]++
			return scan("winrm"), &scanner.SystemInfo{OS: scanner.OSInfo{Caption: "Windows", Version: "10", BuildNumber: "20348"}, Computer: scanner.ComputerInfo{Name: "fixture", DNSHostName: "fixture", Domain: "example.test", DomainRole: 3}}, []scanner.InstalledProgram{{DisplayName: "Synthetic application", DisplayVersion: "1", Publisher: "Fixture"}}, nil
		},
	}
}

func TestAPIPipelineStoresScopedDeduplicatedAuthenticatedInventory(t *testing.T) {
	s, _ := pipelineTestServer(t)
	tenant, err := s.db.InsertTenant(&model.Tenant{Name: "Other", Slug: "other", EnrollSecret: "synthetic-only"})
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	otherID, err := s.db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: "192.0.2.2", Hostname: "must-remain", FirstSeen: old, LastSeen: old})
	if err != nil {
		t.Fatal(err)
	}
	var calls [3]int
	runners := pipelineFixtureRunners(&calls)
	req := scanRequest{Context: "internal", Target: "192.0.2.1", User: "synthetic", Password: "synthetic-only"}
	for i := 0; i < 2; i++ {
		job := pipelineStartJob(t, s.jobs, "pipeline", req.Target)
		s.runPipeline(job, req, tenant, runners)
		if got := s.jobs.Get(job); got.Status != "completed" {
			t.Fatalf("pipeline failed: %+v", got)
		}
	}
	asset, err := s.db.GetAssetByIP("internal", req.Target, tenant)
	if err != nil || asset == nil || !asset.CredentialedScan || asset.LastAuthenticatedScan.IsZero() {
		t.Fatalf("missing authenticated inventory: %v", err)
	}
	other, err := s.db.GetAsset(otherID, 1)
	if err != nil || other.Hostname != "must-remain" || other.CredentialedScan || !other.LastSeen.Equal(old) {
		t.Fatal("cross-tenant asset changed")
	}
	findings, err := s.db.ListFindingsByTenant(tenant)
	if err != nil || len(findings) != 2 {
		t.Fatalf("duplicate/missing findings: %d %v", len(findings), err)
	}
	software, err := s.db.ListSoftwareByTenant(tenant)
	if err != nil || len(software) != 1 || software[0].AssetID != asset.ID {
		t.Fatalf("duplicate/missing software: %v", err)
	}
	foreign, _ := s.db.ListSoftwareByTenant(1)
	if len(foreign) != 0 {
		t.Fatal("software assigned to default tenant")
	}
	runs, err := s.db.ListScanRuns(tenant)
	if err != nil || len(runs) != 6 {
		t.Fatalf("missing scan provenance: %v", err)
	}
}

func TestAPIPipelineTenantIPCollisionFailsWithoutChangingOtherTenant(t *testing.T) {
	s, _ := pipelineTestServer(t)
	tenant, err := s.db.InsertTenant(&model.Tenant{Name: "Other", Slug: "other", EnrollSecret: "synthetic-only"})
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	otherID, err := s.db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: "192.0.2.1", Hostname: "must-remain", FirstSeen: old, LastSeen: old})
	if err != nil {
		t.Fatal(err)
	}
	var calls [3]int
	req := scanRequest{Context: "internal", Target: "192.0.2.1", User: "synthetic", Password: "synthetic-only"}
	job := pipelineStartJob(t, s.jobs, "pipeline", req.Target)
	s.runPipeline(job, req, tenant, pipelineFixtureRunners(&calls))
	got := s.jobs.Get(job)
	if got.Status != "failed" || got.Error != "storing discovered asset failed" || calls != [3]int{1, 0, 0} {
		t.Fatalf("collision did not fail before later scans: %+v calls=%v", got, calls)
	}
	other, err := s.db.GetAsset(otherID, 1)
	if err != nil || other == nil || other.Hostname != "must-remain" || other.CredentialedScan || !other.LastSeen.Equal(old) {
		t.Fatal("colliding asset in another tenant changed")
	}
	asset, err := s.db.GetAssetByIP("internal", req.Target, tenant)
	if err != nil || asset != nil {
		t.Fatal("collision assigned another tenant's asset")
	}
	findings, err := s.db.ListFindingsByTenant(tenant)
	if err != nil || len(findings) != 0 {
		t.Fatal("collision produced findings")
	}
	software, err := s.db.ListSoftwareByTenant(tenant)
	if err != nil || len(software) != 0 {
		t.Fatal("collision produced software inventory")
	}
}

func TestAPIPipelineFailuresDoNotCompleteOrMarkAuthenticated(t *testing.T) {
	for _, test := range []struct {
		name, trigger      string
		maxPort, maxEnrich int
	}{
		{"discovery_run", "BEFORE INSERT ON scan_runs", 0, 0},
		{"discovery_asset", "BEFORE INSERT ON assets", 0, 0},
		{"port_finding", "BEFORE INSERT ON findings", 1, 0},
		{"enrich_run", "BEFORE INSERT ON scan_runs WHEN NEW.tool = 'winrm'", 1, 1},
		{"software", "BEFORE INSERT ON software", 1, 1},
		{"authenticated", "BEFORE UPDATE OF credentialed_scan ON assets", 1, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, path := pipelineTestServer(t)
			raw, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			if _, err := raw.Exec("CREATE TRIGGER fail_pipeline " + test.trigger + " BEGIN SELECT RAISE(FAIL, 'synthetic-private-storage-error'); END"); err != nil {
				t.Fatal(err)
			}
			var calls [3]int
			req := scanRequest{Context: "internal", Target: "192.0.2.1", User: "synthetic", Password: "synthetic-only"}
			job := pipelineStartJob(t, s.jobs, "pipeline", req.Target)
			s.runPipeline(job, req, 1, pipelineFixtureRunners(&calls))
			got := s.jobs.Get(job)
			if got.Status != "failed" || strings.Contains(got.Error, "synthetic-private") || calls[1] > test.maxPort || calls[2] > test.maxEnrich {
				t.Fatalf("failure hidden/continued: %+v calls=%v", got, calls)
			}
			asset, err := s.db.GetAssetByIP("internal", req.Target, 1)
			if err != nil {
				t.Fatal(err)
			}
			if asset != nil && asset.CredentialedScan {
				t.Fatal("incomplete evidence marked authenticated")
			}
		})
	}
	s, _ := pipelineTestServer(t)
	var calls [3]int
	runners := pipelineFixtureRunners(&calls)
	runners.enrich = func(string, string, string, bool) (*model.ScanRun, *scanner.SystemInfo, []scanner.InstalledProgram, error) {
		return nil, nil, nil, fmt.Errorf("synthetic-password remote response")
	}
	job := pipelineStartJob(t, s.jobs, "pipeline", "192.0.2.1")
	s.runPipeline(job, scanRequest{Context: "internal", Target: "192.0.2.1", User: "synthetic", Password: "synthetic-password"}, 1, runners)
	if got := s.jobs.Get(job); got.Status != "failed" || strings.Contains(got.Error, "synthetic-password") {
		t.Fatalf("credential error handling: %+v", got)
	}
}

func TestAPIPipelineRejectsPartialCredentialsBeforeStartingJob(t *testing.T) {
	s, _ := pipelineTestServer(t)
	for _, body := range []string{`{"context":"internal","target":"192.0.2.1","user":"synthetic"}`, `{"context":"internal","target":"192.0.2.1","password":"synthetic"}`} {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/actions/pipeline", strings.NewReader(body))
		w := httptest.NewRecorder()
		s.handleRunPipeline(w, r)
		if w.Code != http.StatusBadRequest || len(s.jobs.List()) != 0 {
			t.Fatal("partial credentials started pipeline")
		}
	}
}

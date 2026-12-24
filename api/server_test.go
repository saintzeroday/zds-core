package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/auditlog"
	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/itdr"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/notify"
	"github.com/saintzeroday/zds-core/store"
)

func testDB(t *testing.T) *store.DB {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func seedTestData(t *testing.T, db *store.DB) {
	t.Helper()
	now := time.Now()

	_, err := db.InsertAsset(&model.Asset{
		TenantID:  1,
		Context:   "internal",
		IPAddress: "10.0.0.1",
		Hostname:  "server1",
		FirstSeen: now,
		LastSeen:  now,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = db.InsertFinding(&model.Finding{
		TenantID:     1,
		AssetID:      1,
		Scanner:      "nmap",
		Category:     "port",
		Title:        "22/tcp ssh OpenSSH 8.9",
		Severity:     "info",
		DiscoveredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHealthEndpoint(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/health", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleHealth status = %d, want %d", w.Code, http.StatusOK)
	}

	ct := w.Header().Get("Content-Type")
	if ct != "application/json" {
		t.Errorf("handleHealth Content-Type = %q, want %q", ct, "application/json")
	}

	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleHealth body is not valid JSON: %v", err)
	}
	if body["status"] != "ok" {
		t.Errorf("handleHealth status field = %v, want %q", body["status"], "ok")
	}
}

func TestAuthMiddlewareRejectsMissingKey(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db, WithAPIKey("test-secret-key"))

	req := httptest.NewRequest("GET", "/api/v1/assets", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("missing key status = %d, want %d", w.Code, http.StatusUnauthorized)
	}
}

func TestAuthMiddlewareRejectsWrongKey(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db, WithAPIKey("test-secret-key"))

	req := httptest.NewRequest("GET", "/api/v1/assets", nil)
	req.Header.Set("X-API-Key", "wrong-key")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("wrong key status = %d, want %d", w.Code, http.StatusUnauthorized)
	}
}

func TestAuthMiddlewareAcceptsValidKey(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db, WithAPIKey("test-secret-key"))

	req := httptest.NewRequest("GET", "/api/v1/assets", nil)
	req.Header.Set("X-API-Key", "test-secret-key")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("valid key status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestAuthMiddlewareRejectsQueryParam(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db, WithAPIKey("test-secret-key"))

	// API key via query parameter should be rejected to prevent key leakage in logs.
	req := httptest.NewRequest("GET", "/api/v1/assets?api_key=test-secret-key", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("query param key status = %d, want %d", w.Code, http.StatusUnauthorized)
	}
}

func TestAuthMiddlewareNoKeyConfigured(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db) // no WithAPIKey

	req := httptest.NewRequest("GET", "/api/v1/assets", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("no key configured status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestAssetsEndpoint(t *testing.T) {
	db := testDB(t)
	seedTestData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/assets", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListAssets status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleListAssets body is not valid JSON array: %v", err)
	}
	if len(body) != 1 {
		t.Errorf("handleListAssets returned %d assets, want 1", len(body))
	}
}

func TestAssetsEndpointContextFilter(t *testing.T) {
	db := testDB(t)
	seedTestData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/assets?context=external", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListAssets context filter status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	if len(body) != 0 {
		t.Errorf("handleListAssets context=external returned %d assets, want 0", len(body))
	}
}

func TestGetAssetEndpoint(t *testing.T) {
	db := testDB(t)
	seedTestData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/assets/1", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleGetAsset status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleGetAsset body is not valid JSON: %v", err)
	}
	if body["ip_address"] != "10.0.0.1" {
		t.Errorf("handleGetAsset ip_address = %v, want %q", body["ip_address"], "10.0.0.1")
	}
}

func TestGetAssetNotFound(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/assets/999", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("handleGetAsset not found status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestFindingsEndpoint(t *testing.T) {
	db := testDB(t)
	seedTestData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/findings", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListFindings status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleListFindings body is not valid JSON array: %v", err)
	}
	if len(body) != 1 {
		t.Errorf("handleListFindings returned %d findings, want 1", len(body))
	}
}

func TestTenantsEndpoint(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/tenants", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListTenants status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleListTenants body is not valid JSON array: %v", err)
	}
	// Default tenant should exist
	if len(body) < 1 {
		t.Errorf("handleListTenants returned %d tenants, want >= 1", len(body))
	}
}

func TestCreateTenantEndpoint(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	body := `{"name":"Test Org","slug":"test-org","frameworks":"cmmc"}`
	req := httptest.NewRequest("POST", "/api/v1/tenants", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Errorf("handleCreateTenant status = %d, want %d", w.Code, http.StatusCreated)
	}

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["name"] != "Test Org" {
		t.Errorf("handleCreateTenant name = %v, want %q", resp["name"], "Test Org")
	}
}

func TestCreateTenantValidation(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	body := `{"name":"","slug":""}`
	req := httptest.NewRequest("POST", "/api/v1/tenants", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handleCreateTenant validation status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestGetTenantEndpoint(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/tenants/1", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleGetTenant status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	if body["slug"] != "default" {
		t.Errorf("handleGetTenant slug = %v, want %q", body["slug"], "default")
	}
}

func TestGetTenantCrossTenantDenied(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	// Request tenant 999 without X-Tenant-ID header (defaults to tenant 1) — should be denied
	req := httptest.NewRequest("GET", "/api/v1/tenants/999", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("handleGetTenant cross-tenant status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestReportSummaryEndpoint(t *testing.T) {
	db := testDB(t)
	seedTestData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/reports/summary", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleReportSummary status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleReportSummary body is not valid JSON: %v", err)
	}
	if _, ok := body["findings"]; !ok {
		t.Error("handleReportSummary missing 'findings' field")
	}
	if _, ok := body["assets"]; !ok {
		t.Error("handleReportSummary missing 'assets' field")
	}
}

func TestReportComplianceEndpoint(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/reports/compliance", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleReportCompliance status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestReportBreachesEndpoint(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/reports/breaches", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleReportBreaches status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestGetScanNotFound(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/scans/999", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("handleGetScan not found status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestGetScanSuccess(t *testing.T) {
	db := testDB(t)
	now := time.Now()
	_, err := db.InsertScanRun(&model.ScanRun{
		TenantID:  1,
		Tool:      "nmap",
		Target:    "10.0.0.0/24",
		StartTime: now,
		EndTime:   now,
		Status:    "completed",
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/scans/1", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleGetScan status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleGetScan body is not valid JSON: %v", err)
	}
	if body["tool"] != "nmap" {
		t.Errorf("handleGetScan tool = %v, want %q", body["tool"], "nmap")
	}
	if body["target"] != "10.0.0.0/24" {
		t.Errorf("handleGetScan target = %v, want %q", body["target"], "10.0.0.0/24")
	}
	if body["status"] != "completed" {
		t.Errorf("handleGetScan status field = %v, want %q", body["status"], "completed")
	}
}

func TestGetScanBadID(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/scans/abc", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handleGetScan bad id status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestFindingsSeverityFilter(t *testing.T) {
	db := testDB(t)
	now := time.Now()

	// Create asset
	_, err := db.InsertAsset(&model.Asset{
		TenantID:  1,
		Context:   "internal",
		IPAddress: "10.0.0.1",
		Hostname:  "server1",
		FirstSeen: now,
		LastSeen:  now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Seed findings with different severities
	for _, sev := range []string{"high", "medium", "info"} {
		_, err := db.InsertFinding(&model.Finding{
			TenantID:     1,
			AssetID:      1,
			Scanner:      "nmap",
			Category:     "port",
			Title:        sev + " finding",
			Severity:     sev,
			DiscoveredAt: now,
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/findings?severity=high", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("findings severity filter status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("findings severity filter body is not valid JSON array: %v", err)
	}
	if len(body) != 1 {
		t.Errorf("findings severity=high returned %d, want 1", len(body))
	}
}

func TestFindingsContextFilter(t *testing.T) {
	db := testDB(t)
	now := time.Now()

	// Create internal asset
	_, err := db.InsertAsset(&model.Asset{
		TenantID:  1,
		Context:   "internal",
		IPAddress: "10.0.0.1",
		Hostname:  "server1",
		FirstSeen: now,
		LastSeen:  now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create external asset
	_, err = db.InsertAsset(&model.Asset{
		TenantID:  1,
		Context:   "external",
		IPAddress: "203.0.113.1",
		Hostname:  "web1",
		FirstSeen: now,
		LastSeen:  now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Finding on internal asset
	_, err = db.InsertFinding(&model.Finding{
		TenantID:     1,
		AssetID:      1,
		Scanner:      "nmap",
		Category:     "port",
		Title:        "22/tcp ssh",
		Severity:     "info",
		DiscoveredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Finding on external asset
	_, err = db.InsertFinding(&model.Finding{
		TenantID:     1,
		AssetID:      2,
		Scanner:      "nmap",
		Category:     "port",
		Title:        "443/tcp https",
		Severity:     "info",
		DiscoveredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/findings?context=internal", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("findings context filter status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("findings context filter body is not valid JSON array: %v", err)
	}
	if len(body) != 1 {
		t.Errorf("findings context=internal returned %d, want 1", len(body))
	}
}

func TestFindingsStateFilter(t *testing.T) {
	db := testDB(t)
	now := time.Now()

	_, err := db.InsertAsset(&model.Asset{
		TenantID:  1,
		Context:   "internal",
		IPAddress: "10.0.0.1",
		Hostname:  "server1",
		FirstSeen: now,
		LastSeen:  now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Open finding
	_, err = db.InsertFinding(&model.Finding{
		TenantID:     1,
		AssetID:      1,
		Scanner:      "nmap",
		Category:     "port",
		Title:        "22/tcp ssh open",
		Severity:     "info",
		State:        "open",
		DiscoveredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Remediated finding
	_, err = db.InsertFinding(&model.Finding{
		TenantID:     1,
		AssetID:      1,
		Scanner:      "nmap",
		Category:     "port",
		Title:        "23/tcp telnet remediated",
		Severity:     "high",
		State:        "remediated",
		DiscoveredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/findings?state=open", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("findings state filter status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("findings state filter body is not valid JSON array: %v", err)
	}
	if len(body) != 1 {
		t.Errorf("findings state=open returned %d, want 1", len(body))
	}
}

func TestFindingsCombinedFilters(t *testing.T) {
	db := testDB(t)
	now := time.Now()

	_, err := db.InsertAsset(&model.Asset{
		TenantID:  1,
		Context:   "internal",
		IPAddress: "10.0.0.1",
		Hostname:  "server1",
		FirstSeen: now,
		LastSeen:  now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// high + open (should match)
	_, err = db.InsertFinding(&model.Finding{
		TenantID:     1,
		AssetID:      1,
		Scanner:      "nmap",
		Category:     "port",
		Title:        "23/tcp telnet",
		Severity:     "high",
		State:        "open",
		DiscoveredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// high + remediated (should NOT match)
	_, err = db.InsertFinding(&model.Finding{
		TenantID:     1,
		AssetID:      1,
		Scanner:      "nmap",
		Category:     "port",
		Title:        "21/tcp ftp",
		Severity:     "high",
		State:        "remediated",
		DiscoveredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// medium + open (should NOT match)
	_, err = db.InsertFinding(&model.Finding{
		TenantID:     1,
		AssetID:      1,
		Scanner:      "nmap",
		Category:     "port",
		Title:        "80/tcp http",
		Severity:     "medium",
		State:        "open",
		DiscoveredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/findings?severity=high&state=open", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("findings combined filter status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("findings combined filter body is not valid JSON array: %v", err)
	}
	if len(body) != 1 {
		t.Errorf("findings severity=high&state=open returned %d, want 1", len(body))
	}
}

func TestM365ListEmpty(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/cloud/m365/results", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("m365 list empty status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("m365 list empty body is not valid JSON array: %v", err)
	}
	if len(body) != 0 {
		t.Errorf("m365 list empty returned %d, want 0", len(body))
	}
}

func TestM365ListWithData(t *testing.T) {
	db := testDB(t)

	_, err := db.InsertM365ScanResult(&model.M365ScanResult{
		TenantID:       1,
		AzureTenantID:  "abc-123",
		OverallScore:   85,
		CategoryScores: map[string]int{"identity": 90, "data": 80},
		TotalChecks:    18,
		PassedChecks:   15,
		FailedChecks:   3,
		ResultsJSON:    "[]",
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/cloud/m365/results", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("m365 list with data status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("m365 list with data body is not valid JSON array: %v", err)
	}
	if len(body) != 1 {
		t.Errorf("m365 list with data returned %d, want 1", len(body))
	}
}

func TestM365GetByID(t *testing.T) {
	db := testDB(t)

	id, err := db.InsertM365ScanResult(&model.M365ScanResult{
		TenantID:       1,
		AzureTenantID:  "abc-123",
		OverallScore:   85,
		CategoryScores: map[string]int{"identity": 90},
		TotalChecks:    18,
		PassedChecks:   15,
		FailedChecks:   3,
		ResultsJSON:    "[]",
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(db)

	req := httptest.NewRequest("GET", fmt.Sprintf("/api/v1/cloud/m365/results/%d", id), nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("m365 get by id status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("m365 get by id body is not valid JSON: %v", err)
	}
	if body["azure_tenant_id"] != "abc-123" {
		t.Errorf("m365 get by id azure_tenant_id = %v, want %q", body["azure_tenant_id"], "abc-123")
	}
	score, ok := body["overall_score"].(float64)
	if !ok || int(score) != 85 {
		t.Errorf("m365 get by id overall_score = %v, want 85", body["overall_score"])
	}
}

func TestM365GetNotFound(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/cloud/m365/results/999", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("m365 get not found status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestM365GetBadID(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/cloud/m365/results/abc", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("m365 get bad id status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestIOCsEndpoint(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/iocs", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListIOCs status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleListIOCs body is not valid JSON array: %v", err)
	}
}

func TestVulnerabilitiesEndpoint(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/vulnerabilities", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListVulnerabilities status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleListVulnerabilities body is not valid JSON array: %v", err)
	}
}

func TestRegisterAgentEndpoint(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	body := `{"hostname":"server-01","ip_address":"10.0.0.5","os_family":"windows","agent_version":"1.0.0"}`
	req := httptest.NewRequest("POST", "/api/v1/agents/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Errorf("register agent status = %d, want %d", w.Code, http.StatusCreated)
	}

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["accepted"] != true {
		t.Errorf("accepted = %v, want true", resp["accepted"])
	}
	if resp["agent_id"] == nil || resp["agent_id"] == "" {
		t.Error("agent_id should be non-empty")
	}
	if resp["token"] == nil || resp["token"] == "" {
		t.Error("token should be non-empty")
	}
}

// TestRegisterAgentEnrollSecret proves the per-tenant enrollment gate: an agent
// can only register into a tenant whose secret it presents. This is the write-side
// wall — customer A's agent cannot enroll into customer B.
func TestRegisterAgentEnrollSecret(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	// A tenant with a secret (InsertTenant generates one).
	tnt := &model.Tenant{Name: "Acme", Slug: "acme"}
	if _, err := db.InsertTenant(tnt); err != nil {
		t.Fatalf("InsertTenant() error = %v", err)
	}
	if tnt.EnrollSecret == "" {
		t.Fatal("expected a generated enroll secret")
	}

	post := func(body string) int {
		req := httptest.NewRequest("POST", "/api/v1/agents/register", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w.Code
	}

	base := `"hostname":"h","ip_address":"10.0.0.9","os_family":"windows","agent_version":"1.0.0","tenant_slug":"acme"`
	if code := post("{" + base + "}"); code != http.StatusForbidden {
		t.Errorf("register with NO secret = %d, want 403", code)
	}
	if code := post(`{` + base + `,"enroll_secret":"wrong"}`); code != http.StatusForbidden {
		t.Errorf("register with WRONG secret = %d, want 403", code)
	}
	if code := post(`{` + base + `,"enroll_secret":"` + tnt.EnrollSecret + `"}`); code != http.StatusCreated {
		t.Errorf("register with CORRECT secret = %d, want 201", code)
	}
}

func TestRegisterAgentValidation(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	body := `{"hostname":"","ip_address":""}`
	req := httptest.NewRequest("POST", "/api/v1/agents/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("register agent validation status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestAgentHeartbeatEndpoint(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	// Register first
	regBody := `{"hostname":"hb-server","ip_address":"10.0.0.10","agent_version":"1.0.0"}`
	req := httptest.NewRequest("POST", "/api/v1/agents/register", strings.NewReader(regBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	var regResp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &regResp)
	agentID := regResp["agent_id"].(string)

	// Heartbeat
	hbBody := `{"agent_id":"` + agentID + `","status":"healthy","uptime_seconds":3600}`
	req = httptest.NewRequest("POST", "/api/v1/agents/heartbeat", strings.NewReader(hbBody))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("heartbeat status = %d, want %d", w.Code, http.StatusOK)
	}

	var hbResp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &hbResp)
	if hbResp["acknowledged"] != true {
		t.Errorf("acknowledged = %v, want true", hbResp["acknowledged"])
	}
}

func TestAgentHeartbeatNotFound(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	body := `{"agent_id":"nonexistent","status":"healthy"}`
	req := httptest.NewRequest("POST", "/api/v1/agents/heartbeat", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("heartbeat not found status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestListAgentsEndpoint(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	// Register an agent
	body := `{"hostname":"list-server","ip_address":"10.0.0.20","agent_version":"1.0.0"}`
	req := httptest.NewRequest("POST", "/api/v1/agents/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	// List
	req = httptest.NewRequest("GET", "/api/v1/agents", nil)
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("list agents status = %d, want %d", w.Code, http.StatusOK)
	}

	var agents []interface{}
	json.Unmarshal(w.Body.Bytes(), &agents)
	if len(agents) != 1 {
		t.Errorf("list agents returned %d, want 1", len(agents))
	}
}

func TestGetAgentNotFound(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/agents/nonexistent-id", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("get agent not found status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

// --- Group 4: EDR endpoints ---

func TestEDRStatusNotConfigured(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db) // no WithWazuh

	req := httptest.NewRequest("GET", "/api/v1/edr/status", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("handleEDRStatus status = %d, want %d", w.Code, http.StatusServiceUnavailable)
	}
}

func TestEDRAgentsNotConfigured(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/edr/agents", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("handleEDRAgents status = %d, want %d", w.Code, http.StatusServiceUnavailable)
	}
}

func TestEDRAlertsNotConfigured(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/edr/alerts", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("handleEDRAlerts status = %d, want %d", w.Code, http.StatusServiceUnavailable)
	}
}

func TestEDRSyncsEmpty(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/edr/syncs", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleEDRSyncs status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleEDRSyncs body is not valid JSON: %v", err)
	}
	syncs, ok := body["syncs"]
	if !ok {
		t.Error("handleEDRSyncs missing 'syncs' field")
	}
	if syncs != nil {
		if arr, ok := syncs.([]interface{}); ok && len(arr) != 0 {
			t.Errorf("handleEDRSyncs returned %d syncs, want 0", len(arr))
		}
	}
}

func seedEDRSyncData(t *testing.T, db *store.DB) {
	t.Helper()
	now := time.Now()

	for i := 0; i < 3; i++ {
		_, err := db.InsertEDRSync(&model.EDRSync{
			TenantID:    1,
			SyncType:    "agents",
			Status:      "completed",
			ItemsSynced: 10 + i,
			StartedAt:   now.Add(-time.Duration(i) * time.Hour),
			CompletedAt: now.Add(-time.Duration(i)*time.Hour + 5*time.Minute),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestEDRSyncsWithData(t *testing.T) {
	db := testDB(t)
	seedEDRSyncData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/edr/syncs", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleEDRSyncs status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &body)

	total, ok := body["total"].(float64)
	if !ok {
		t.Error("handleEDRSyncs missing 'total' field")
	}
	if int(total) != 3 {
		t.Errorf("handleEDRSyncs total = %d, want 3", int(total))
	}
}

// --- Group 5: Patches CRUD ---

func seedPatchData(t *testing.T, db *store.DB) {
	t.Helper()
	now := time.Now()

	// Need an asset for deployments (FK constraint)
	_, err := db.InsertAsset(&model.Asset{
		TenantID:  1,
		Context:   "internal",
		IPAddress: "10.0.0.50",
		Hostname:  "patch-test-host",
		FirstSeen: now,
		LastSeen:  now,
	})
	if err != nil {
		t.Fatal(err)
	}

	patches := []model.PatchEntry{
		{TenantID: 1, PackageName: "openssl", Vendor: "OpenSSL", CurrentVersion: "1.1.1", AvailableVersion: "3.0.12", OS: "linux", Category: "os", Severity: "critical", Status: "available"},
		{TenantID: 1, PackageName: "Chrome", Vendor: "Google", CurrentVersion: "120.0", AvailableVersion: "122.0", OS: "windows", Category: "third_party", Severity: "high", Status: "approved"},
		{TenantID: 1, PackageName: "curl", Vendor: "curl", CurrentVersion: "7.88", AvailableVersion: "8.5.0", OS: "linux", Category: "os", Severity: "medium", Status: "available"},
	}
	for _, p := range patches {
		_, err := db.InsertPatchEntry(&p)
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestListPatchesEmpty(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/patches", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListPatches status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleListPatches body is not valid JSON array: %v", err)
	}
	if len(body) != 0 {
		t.Errorf("handleListPatches returned %d patches, want 0", len(body))
	}
}

func TestListPatchesWithData(t *testing.T) {
	db := testDB(t)
	seedPatchData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/patches", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListPatches status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	if len(body) != 3 {
		t.Errorf("handleListPatches returned %d patches, want 3", len(body))
	}
}

func TestListPatchesStatusFilter(t *testing.T) {
	db := testDB(t)
	seedPatchData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/patches?status=approved", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListPatches status filter status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	if len(body) != 1 {
		t.Errorf("handleListPatches status=approved returned %d patches, want 1", len(body))
	}
}

func TestGetPatchSuccess(t *testing.T) {
	db := testDB(t)
	seedPatchData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/patches/1", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleGetPatch status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	if body["package_name"] != "openssl" {
		t.Errorf("handleGetPatch package_name = %v, want %q", body["package_name"], "openssl")
	}
}

func TestGetPatchNotFound(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/patches/999", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("handleGetPatch not found status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestGetPatchBadID(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/patches/abc", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handleGetPatch bad id status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestApprovePatchSuccess(t *testing.T) {
	db := testDB(t)
	seedPatchData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("POST", "/api/v1/patches/1/approve", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleApprovePatch status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	if body["status"] != "approved" {
		t.Errorf("handleApprovePatch status = %v, want %q", body["status"], "approved")
	}
}

func TestApprovePatchNotFound(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("POST", "/api/v1/patches/999/approve", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("handleApprovePatch not found status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestPatchStatsEmpty(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/patches/stats", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handlePatchStats status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handlePatchStats body is not valid JSON: %v", err)
	}
	if _, ok := body["total_patches"]; !ok {
		t.Error("handlePatchStats missing 'total_patches' field")
	}
}

func TestPatchStatsWithData(t *testing.T) {
	db := testDB(t)
	seedPatchData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/patches/stats", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handlePatchStats status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	total := int(body["total_patches"].(float64))
	if total != 3 {
		t.Errorf("handlePatchStats total_patches = %d, want 3", total)
	}
	pending := int(body["pending_approval"].(float64))
	if pending != 2 {
		t.Errorf("handlePatchStats pending_approval = %d, want 2", pending)
	}
	approved := int(body["approved"].(float64))
	if approved != 1 {
		t.Errorf("handlePatchStats approved = %d, want 1", approved)
	}
}

func TestListPatchPoliciesEmpty(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/patches/policies", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListPatchPolicies status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleListPatchPolicies body is not valid JSON array: %v", err)
	}
	if len(body) != 0 {
		t.Errorf("handleListPatchPolicies returned %d policies, want 0", len(body))
	}
}

func TestCreatePatchPolicySuccess(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	body := `{"name":"Auto-approve critical","description":"Auto-approve critical patches","severity_filter":"critical","auto_approve":true}`
	req := httptest.NewRequest("POST", "/api/v1/patches/policies", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Errorf("handleCreatePatchPolicy status = %d, want %d", w.Code, http.StatusCreated)
	}

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["name"] != "Auto-approve critical" {
		t.Errorf("handleCreatePatchPolicy name = %v, want %q", resp["name"], "Auto-approve critical")
	}
	if resp["enabled"] != true {
		t.Errorf("handleCreatePatchPolicy enabled = %v, want true", resp["enabled"])
	}
}

func TestCreatePatchPolicyValidation(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	body := `{"name":"","description":"missing name"}`
	req := httptest.NewRequest("POST", "/api/v1/patches/policies", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handleCreatePatchPolicy validation status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestListPatchDeployments(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/patches/deployments", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListPatchDeployments status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleListPatchDeployments body is not valid JSON array: %v", err)
	}
	if len(body) != 0 {
		t.Errorf("handleListPatchDeployments returned %d deployments, want 0", len(body))
	}
}

func TestCreatePatchDeploymentSuccess(t *testing.T) {
	db := testDB(t)
	seedPatchData(t, db) // creates asset id=1 and patches id=1,2,3
	srv := NewServer(db)

	body := `{"patch_id":1,"asset_id":1,"agent_id":"agent-abc"}`
	req := httptest.NewRequest("POST", "/api/v1/patches/deployments", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Errorf("handleCreatePatchDeployment status = %d, want %d", w.Code, http.StatusCreated)
	}

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["status"] != "pending" {
		t.Errorf("handleCreatePatchDeployment status = %v, want %q", resp["status"], "pending")
	}
	if int(resp["patch_id"].(float64)) != 1 {
		t.Errorf("handleCreatePatchDeployment patch_id = %v, want 1", resp["patch_id"])
	}
}

func TestUpdateDeploymentStatus(t *testing.T) {
	db := testDB(t)
	seedPatchData(t, db)
	srv := NewServer(db)

	// Create a deployment first
	createBody := `{"patch_id":1,"asset_id":1,"agent_id":"agent-xyz"}`
	req := httptest.NewRequest("POST", "/api/v1/patches/deployments", strings.NewReader(createBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("setup: create deployment status = %d, want %d", w.Code, http.StatusCreated)
	}

	var created map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &created)
	deployID := int(created["id"].(float64))

	// Update status
	updateBody := `{"status":"installed"}`
	req = httptest.NewRequest("PUT", "/api/v1/patches/deployments/"+strconv.Itoa(deployID)+"/status", strings.NewReader(updateBody))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleUpdateDeploymentStatus status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["status"] != "installed" {
		t.Errorf("handleUpdateDeploymentStatus status = %v, want %q", resp["status"], "installed")
	}
}

// --- Group 6: Remote Sessions ---

func TestCreateRemoteSessionSuccess(t *testing.T) {
	db := testDB(t)
	if _, err := db.InsertAgent(&model.Agent{AgentID: "agent-abc", TenantID: 1, Hostname: "synthetic", IPAddress: "192.0.2.1", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db)

	body := `{"agent_id":"agent-abc","session_type":"terminal","width":1024,"height":768,"quality":80}`
	req := httptest.NewRequest("POST", "/api/v1/remote/sessions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusCreated)
	}

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["accepted"] != true {
		t.Errorf("accepted = %v, want true", resp["accepted"])
	}
	if resp["session_id"] == nil || resp["session_id"] == "" {
		t.Error("session_id should be non-empty")
	}
}

func TestCreateRemoteSessionValidation(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	body := `{"agent_id":"","session_type":"terminal"}`
	req := httptest.NewRequest("POST", "/api/v1/remote/sessions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestListRemoteSessionsEmpty(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/remote/sessions", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("body is not valid JSON array: %v", err)
	}
	if len(body) != 0 {
		t.Errorf("list remote sessions returned %d, want 0", len(body))
	}
}

func TestGetRemoteSessionNotFound(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/remote/sessions/nonexistent", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestCloseRemoteSessionNotFound(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("POST", "/api/v1/remote/sessions/nonexistent/close", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

// --- Group 7: Agent extended tests ---

// registerTestAgent is a helper that registers an agent via POST and returns the agent_id.
func registerTestAgent(t *testing.T, srv *Server, hostname, ip string) string {
	t.Helper()
	body := `{"hostname":"` + hostname + `","ip_address":"` + ip + `","agent_version":"1.0.0"}`
	req := httptest.NewRequest("POST", "/api/v1/agents/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("register agent status = %d, want %d", w.Code, http.StatusCreated)
	}
	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	return resp["agent_id"].(string)
}

func TestGetAgentSuccess(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	agentID := registerTestAgent(t, srv, "get-agent-srv", "10.0.0.50")

	req := httptest.NewRequest("GET", "/api/v1/agents/"+agentID, nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("body is not valid JSON: %v", err)
	}
	if body["hostname"] != "get-agent-srv" {
		t.Errorf("hostname = %v, want %q", body["hostname"], "get-agent-srv")
	}
	if body["agent_id"] != agentID {
		t.Errorf("agent_id = %v, want %q", body["agent_id"], agentID)
	}
}

func TestAgentResultsSoftwareInventory(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	agentID := registerTestAgent(t, srv, "sw-inv-srv", "10.0.0.51")

	body := `{"agent_id":"` + agentID + `","scan_type":"software_inventory","results":[{"name":"Chrome","version":"122.0","vendor":"Google"}]}`
	req := httptest.NewRequest("POST", "/api/v1/agents/results", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["accepted"] != true {
		t.Errorf("accepted = %v, want true", resp["accepted"])
	}
}

func TestAgentResultsUnknownScanType(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	agentID := registerTestAgent(t, srv, "unknown-scan-srv", "10.0.0.52")

	body := `{"agent_id":"` + agentID + `","scan_type":"foobar","results":[]}`
	req := httptest.NewRequest("POST", "/api/v1/agents/results", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestAgentResultsAgentNotFound(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	body := `{"agent_id":"nonexistent-agent","scan_type":"software_inventory","results":[]}`
	req := httptest.NewRequest("POST", "/api/v1/agents/results", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestAgentResultsBadJSON(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	body := `{not valid json at all`
	req := httptest.NewRequest("POST", "/api/v1/agents/results", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestAgentTasksSuccess(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	agentID := registerTestAgent(t, srv, "tasks-srv", "10.0.0.53")

	req := httptest.NewRequest("GET", "/api/v1/agents/"+agentID+"/tasks", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Errorf("body is not valid JSON: %v", err)
	}
	tasks, ok := resp["tasks"].([]interface{})
	if !ok {
		t.Error("tasks field missing or not an array")
	} else if len(tasks) != 0 {
		t.Errorf("tasks returned %d, want 0", len(tasks))
	}
}

// --- Group 8: Action/Job endpoints ---

func TestRunDiscoveryValidation(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	body := `{"context":"","target":""}`
	req := httptest.NewRequest("POST", "/api/v1/actions/discover", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestRunPortScanValidation(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	body := `{"context":"","target":""}`
	req := httptest.NewRequest("POST", "/api/v1/actions/scan", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestSyncKEVAccepted(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("POST", "/api/v1/actions/sync/kev", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusAccepted {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusAccepted)
	}

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["job_id"] == nil || resp["job_id"] == "" {
		t.Error("job_id should be non-empty")
	}
	if resp["status"] != "running" {
		t.Errorf("status = %v, want %q", resp["status"], "running")
	}
}

func TestSyncEPSSAccepted(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("POST", "/api/v1/actions/sync/epss", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusAccepted {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusAccepted)
	}

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["job_id"] == nil || resp["job_id"] == "" {
		t.Error("job_id should be non-empty")
	}
}

func TestListJobs(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/jobs", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("body is not valid JSON array: %v", err)
	}
}

// --- Group 9: IOC filters ---

func seedIOCTestData(t *testing.T, db *store.DB) {
	t.Helper()
	now := time.Now()

	iocs := []model.IOC{
		{Type: "ip", Value: "10.0.0.99", Source: "spamhaus", Severity: "high", FirstSeen: now, LastSeen: now, Active: true},
		{Type: "ip", Value: "192.168.1.1", Source: "dshield", Severity: "medium", FirstSeen: now, LastSeen: now, Active: true},
		{Type: "domain", Value: "evil.example.com", Source: "talos", Severity: "high", FirstSeen: now, LastSeen: now, Active: true},
		{Type: "hash", Value: "abc123def456", Source: "mandiant", Severity: "critical", FirstSeen: now, LastSeen: now, Active: true},
	}
	for _, ioc := range iocs {
		if _, err := db.UpsertIOC(&ioc); err != nil {
			t.Fatalf("seed IOC %s/%s: %v", ioc.Type, ioc.Value, err)
		}
	}
}

func TestIOCsTypeFilter(t *testing.T) {
	db := testDB(t)
	seedIOCTestData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/iocs?type=ip", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("body is not valid JSON array: %v", err)
	}
	if len(body) != 2 {
		t.Errorf("type=ip returned %d IOCs, want 2", len(body))
	}
}

func TestIOCsSourceFilter(t *testing.T) {
	db := testDB(t)
	seedIOCTestData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/iocs?source=spamhaus", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("body is not valid JSON array: %v", err)
	}
	if len(body) != 1 {
		t.Errorf("source=spamhaus returned %d IOCs, want 1", len(body))
	}
}

func TestIOCsSearchFilter(t *testing.T) {
	db := testDB(t)
	seedIOCTestData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/iocs?search=10.0.0", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handler status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("body is not valid JSON array: %v", err)
	}
	if len(body) != 1 {
		t.Errorf("search=10.0.0 returned %d IOCs, want 1", len(body))
	}
}

func TestTenantIDHardcoded(t *testing.T) {
	// tenantID is hardcoded to 1 to prevent tenant ID spoofing via header.
	// When multi-tenant auth is implemented, tenant ID will be derived from
	// the authenticated session.
	tests := []struct {
		name   string
		header string
		want   int64
	}{
		{"empty header", "", 1},
		{"header ignored", "2", 1},
		{"invalid ignored", "abc", 1},
		{"zero ignored", "0", 1},
		{"negative ignored", "-1", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			if tt.header != "" {
				r.Header.Set("X-Tenant-ID", tt.header)
			}
			got := tenantID(r)
			if got != tt.want {
				t.Errorf("tenantID(%q) = %d, want %d", tt.header, got, tt.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Audit routes
// ---------------------------------------------------------------------------

func TestAuditListEvents(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	_, err := db.InsertAuditEvent(1, "login", "user1", "User One", "10.0.0.1", "session", "1", "user logged in", true, "{}")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		url  string
	}{
		{"no filter", "/api/v1/audit"},
		{"filter by user", "/api/v1/audit?user=user1"},
		{"filter by action", "/api/v1/audit?action=login"},
		{"with limit", "/api/v1/audit?limit=10"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Errorf("handleListAuditEvents(%s) status = %d, want %d", tt.url, w.Code, http.StatusOK)
			}

			var body map[string]interface{}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Errorf("handleListAuditEvents response not valid json: %v", err)
			}
			if _, ok := body["events"]; !ok {
				t.Error("handleListAuditEvents response missing events field")
			}
		})
	}
}

func TestAuditListEventsEmpty(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/audit", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListAuditEvents empty status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	total, _ := body["total"].(float64)
	if total != 0 {
		t.Errorf("handleListAuditEvents empty total = %v, want 0", total)
	}
}

func TestAuditSummary(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/audit/summary", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleAuditSummary status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleAuditSummary response not valid json: %v", err)
	}
}

// TestAuditMutationMiddleware verifies that the requireAuth-level audit recorder
// emits an event for a state-changing API request (regardless of handler outcome)
// and leaves read requests un-audited. This guards the choke-point wiring that
// makes every operator mutation traceable in the tamper-evident audit log.
func TestAuditMutationMiddleware(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db, WithAPIKey("test-secret-key"))

	// A GET (read) must NOT produce a mutation audit event.
	getReq := httptest.NewRequest("GET", "/api/v1/assets", nil)
	getReq.Header.Set("X-API-Key", "test-secret-key")
	srv.ServeHTTP(httptest.NewRecorder(), getReq)

	if rows, err := db.ListAuditEvents(1, 100); err != nil {
		t.Fatal(err)
	} else if len(rows) != 0 {
		t.Errorf("GET request recorded %d audit events, want 0", len(rows))
	}

	// A POST (mutation) MUST produce exactly one audit event attributed to the
	// caller, naming the resource, even though the empty body makes the handler
	// fail — failed mutations are exactly what an audit log must capture.
	postReq := httptest.NewRequest("POST", "/api/v1/tenants", nil)
	postReq.Header.Set("X-API-Key", "test-secret-key")
	srv.ServeHTTP(httptest.NewRecorder(), postReq)

	rows, err := db.ListAuditEvents(1, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("after POST, audit events = %d, want 1", len(rows))
	}
	got := rows[0]
	if got.Action != string(auditlog.ActionDataCreate) {
		t.Errorf("audit action = %q, want %q", got.Action, auditlog.ActionDataCreate)
	}
	if got.Resource != "/api/v1/tenants" {
		t.Errorf("audit resource = %q, want %q", got.Resource, "/api/v1/tenants")
	}
	if got.Username != "api-key" {
		t.Errorf("audit username = %q, want %q", got.Username, "api-key")
	}
}

// TestAgentOpenPortsDedup is a regression test for the finding-explosion bug
// found by live domain testing: the open_ports handler set no fingerprint and
// used InsertFinding (raw insert), so every agent report cycle re-inserted the
// same ports unbounded (one host accumulated ~17k findings for ~65 real ports).
// The fix sets a stable asset+port+protocol fingerprint and uses UpsertFinding.
// Submitting the same ports three times must yield one finding per port.
func TestAgentOpenPortsDedup(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db) // no CA -> agentCertMatches passes

	if _, err := db.InsertAgent(&model.Agent{
		AgentID: "regress-agent", TenantID: 1, IPAddress: "10.0.0.99",
		Hostname: "regress", OSFamily: "windows", Status: "active",
	}); err != nil {
		t.Fatal(err)
	}

	ports := []agent.OpenPort{
		{Port: 22, Protocol: "tcp", Process: "sshd"},
		{Port: 80, Protocol: "tcp"},
		{Port: 443, Protocol: "tcp", Process: "nginx"},
	}
	portsJSON, _ := json.Marshal(ports)
	body, _ := json.Marshal(agent.ResultSubmission{
		AgentID: "regress-agent", ScanType: "open_ports", Results: portsJSON,
	})

	// Submit the identical report three times, as a real agent would each cycle.
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("POST", "/api/v1/agents/results", bytes.NewReader(body))
		w := httptest.NewRecorder()
		srv.handleAgentResults(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("submission %d: status = %d, want 200 (%s)", i, w.Code, w.Body.String())
		}
	}

	asset, err := db.GetAssetByIP("internal", "10.0.0.99", 1)
	if err != nil || asset == nil {
		t.Fatalf("agent asset not created: %v", err)
	}
	findings, err := db.ListFindingsByAsset(asset.ID)
	if err != nil {
		t.Fatal(err)
	}
	portFindings := 0
	for _, f := range findings {
		if f.Category == "port" {
			portFindings++
		}
	}
	if portFindings != len(ports) {
		t.Errorf("after 3 identical reports of %d ports, got %d port findings, want %d (dedup must hold)",
			len(ports), portFindings, len(ports))
	}
}

// ---------------------------------------------------------------------------
// Attack path routes
// ---------------------------------------------------------------------------

func TestAttackpathAnalyzeEmpty(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("POST", "/api/v1/attackpath/analyze", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleAttackpathAnalyze empty status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	if body["message"] != "no assets found" {
		t.Errorf("handleAttackpathAnalyze empty message = %v, want %q", body["message"], "no assets found")
	}
}

func TestAttackpathAnalyzeWithAssets(t *testing.T) {
	db := testDB(t)
	seedTestData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("POST", "/api/v1/attackpath/analyze", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleAttackpathAnalyze with assets status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestAttackpathAnalyzeReportsCoverage(t *testing.T) {
	db := testDB(t)
	now := time.Now()
	hosts := []struct {
		ip, name, crit string
		exposed        bool
	}{
		{"10.0.5.1", "edge", "medium", true},
		{"10.0.5.2", "dc", "critical", false},
		{"10.0.5.3", "backup", "critical", false},
		{"10.0.5.4", "ws", "low", false},
	}
	for _, h := range hosts {
		if _, err := db.InsertAsset(&model.Asset{
			TenantID: 1, Context: "internal", IPAddress: h.ip, Hostname: h.name,
			Criticality: h.crit, IsInternetFacing: h.exposed, FirstSeen: now, LastSeen: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	srv := NewServer(db)

	req := httptest.NewRequest("POST", "/api/v1/attackpath/analyze", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("analyze status = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}
	var got struct {
		ID             int64 `json:"id"`
		ReachablePairs int   `json:"reachable_pairs"`
		CoveredPairs   int   `json:"covered_pairs"`
		Truncated      bool  `json:"truncated"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.ReachablePairs != 2 || got.CoveredPairs != 2 || got.Truncated {
		t.Errorf("analyze coverage = %+v, want 2 reachable, 2 covered, not truncated", got)
	}

	stored, err := db.GetAnalysisResult(got.ID, 1)
	if err != nil {
		t.Fatalf("GetAnalysisResult(%d) error = %v", got.ID, err)
	}
	if stored.ReachablePairs != 2 || stored.CoveredPairs != 2 || stored.Truncated {
		t.Errorf("stored coverage = %+v, want 2 reachable, 2 covered, not truncated", stored.AttackPathCoverage)
	}
}

func TestAttackpathListResults(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/attackpath/results", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListAttackpathResults status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	if _, ok := body["results"]; !ok {
		t.Error("handleListAttackpathResults response missing results field")
	}
}

func TestAttackpathGetResultNotFound(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/attackpath/results/999", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("handleGetAttackpathResult not found status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestAttackpathGetResultInvalidID(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/attackpath/results/abc", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handleGetAttackpathResult invalid id status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestAttackpathGetResultFound(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	id, err := db.InsertAnalysisResult(1, "[]", 0, 0, 0, "[]", 100)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", fmt.Sprintf("/api/v1/attackpath/results/%d", id), nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleGetAttackpathResult found status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestAttackpathDeleteResult(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	id, err := db.InsertAnalysisResult(1, "[]", 0, 0, 0, "[]", 50)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"invalid id", "/api/v1/attackpath/results/abc", http.StatusBadRequest},
		{"valid delete", fmt.Sprintf("/api/v1/attackpath/results/%d", id), http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("DELETE", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleDeleteAttackpathResult(%s) status = %d, want %d", tt.url, w.Code, tt.want)
			}
		})
	}
}

func TestAttackpathTier0(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/attackpath/tier0", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleAttackpathTier0 status = %d, want %d", w.Code, http.StatusOK)
	}
}

// ---------------------------------------------------------------------------
// Incident routes
// ---------------------------------------------------------------------------

func seedIncident(t *testing.T, db *store.DB) int64 {
	t.Helper()
	id, err := db.InsertIncident(1, "test incident", "desc", "high", "malware")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestIncidentList(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	seedIncident(t, db)

	tests := []struct {
		name string
		url  string
	}{
		{"no filter", "/api/v1/incidents"},
		{"status filter", "/api/v1/incidents?status=open"},
		{"severity filter", "/api/v1/incidents?severity=high"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Errorf("handleListIncidents(%s) status = %d, want %d", tt.url, w.Code, http.StatusOK)
			}
		})
	}
}

func TestIncidentListEmpty(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/incidents", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListIncidents empty status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	if len(body) != 0 {
		t.Errorf("handleListIncidents empty returned %d, want 0", len(body))
	}
}

func TestIncidentCreate(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	tests := []struct {
		name string
		body string
		want int
	}{
		{"valid", `{"title":"inc1","severity":"high","category":"malware"}`, http.StatusCreated},
		{"missing title", `{"severity":"high","category":"malware"}`, http.StatusBadRequest},
		{"missing severity", `{"title":"inc2","category":"malware"}`, http.StatusBadRequest},
		{"missing category", `{"title":"inc3","severity":"high"}`, http.StatusBadRequest},
		{"invalid category", `{"title":"inc4","severity":"high","category":"bogus"}`, http.StatusBadRequest},
		{"invalid json", `{bad}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/v1/incidents", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleCreateIncident(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestIncidentGet(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedIncident(t, db)

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"found", fmt.Sprintf("/api/v1/incidents/%d", id), http.StatusOK},
		{"not found", "/api/v1/incidents/999", http.StatusNotFound},
		{"invalid id", "/api/v1/incidents/abc", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleGetIncident(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestIncidentUpdateStatus(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedIncident(t, db)

	tests := []struct {
		name string
		url  string
		body string
		want int
	}{
		{"valid transition", fmt.Sprintf("/api/v1/incidents/%d/status", id), `{"status":"investigating"}`, http.StatusOK},
		{"missing status", fmt.Sprintf("/api/v1/incidents/%d/status", id), `{}`, http.StatusBadRequest},
		{"invalid status", fmt.Sprintf("/api/v1/incidents/%d/status", id), `{"status":"bogus"}`, http.StatusBadRequest},
		{"invalid id", "/api/v1/incidents/abc/status", `{"status":"investigating"}`, http.StatusBadRequest},
		{"not found", "/api/v1/incidents/999/status", `{"status":"investigating"}`, http.StatusNotFound},
		{"invalid json", fmt.Sprintf("/api/v1/incidents/%d/status", id), `{bad}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("PUT", tt.url, strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleUpdateIncidentStatus(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestIncidentUpdateStatusInvalidTransition(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedIncident(t, db)

	// Move to investigating first.
	if err := db.UpdateIncidentStatus(id, 1, "investigating"); err != nil {
		t.Fatal(err)
	}

	// Try to go back to open (invalid backward transition).
	req := httptest.NewRequest("PUT", fmt.Sprintf("/api/v1/incidents/%d/status", id), strings.NewReader(`{"status":"open"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handleUpdateIncidentStatus backward transition status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestIncidentLinkFinding(t *testing.T) {
	db := testDB(t)
	seedTestData(t, db)
	srv := NewServer(db)
	id := seedIncident(t, db)

	tests := []struct {
		name string
		url  string
		body string
		want int
	}{
		{"valid link", fmt.Sprintf("/api/v1/incidents/%d/findings", id), `{"finding_id":1}`, http.StatusOK},
		{"missing finding_id", fmt.Sprintf("/api/v1/incidents/%d/findings", id), `{}`, http.StatusBadRequest},
		{"invalid id", "/api/v1/incidents/abc/findings", `{"finding_id":1}`, http.StatusBadRequest},
		{"not found", "/api/v1/incidents/999/findings", `{"finding_id":1}`, http.StatusNotFound},
		{"invalid json", fmt.Sprintf("/api/v1/incidents/%d/findings", id), `{bad}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", tt.url, strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleLinkIncidentFinding(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestIncidentTimeline(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedIncident(t, db)

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"found", fmt.Sprintf("/api/v1/incidents/%d/timeline", id), http.StatusOK},
		{"not found", "/api/v1/incidents/999/timeline", http.StatusNotFound},
		{"invalid id", "/api/v1/incidents/abc/timeline", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleGetIncidentTimeline(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestIncidentPlaybooks(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/incidents/playbooks", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListPlaybooks status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleListPlaybooks response not valid json array: %v", err)
	}
	if len(body) == 0 {
		t.Error("handleListPlaybooks returned empty list")
	}
}

// ---------------------------------------------------------------------------
// Workflow routes
// ---------------------------------------------------------------------------

func seedWorkflow(t *testing.T, db *store.DB) int64 {
	t.Helper()
	id, err := db.InsertWorkflow(1, "test workflow", "desc", "manual", "{}", "[]")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestWorkflowList(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	seedWorkflow(t, db)

	req := httptest.NewRequest("GET", "/api/v1/workflows", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListWorkflows status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []store.WorkflowRow
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleListWorkflows response not valid json: %v", err)
	}
	if len(body) != 1 {
		t.Errorf("handleListWorkflows returned %d, want 1", len(body))
	}
}

func TestWorkflowListEmpty(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/workflows", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListWorkflows empty status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestWorkflowCreate(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	tests := []struct {
		name string
		body string
		want int
	}{
		{"valid", `{"name":"wf1","trigger":"manual"}`, http.StatusCreated},
		{"valid with desc", `{"name":"wf2","trigger":"finding_created","description":"test"}`, http.StatusCreated},
		{"missing name", `{"trigger":"manual"}`, http.StatusBadRequest},
		{"missing trigger", `{"name":"wf3"}`, http.StatusBadRequest},
		{"invalid trigger", `{"name":"wf4","trigger":"bogus"}`, http.StatusBadRequest},
		{"invalid json", `{bad}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/v1/workflows", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleCreateWorkflow(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestWorkflowGet(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedWorkflow(t, db)

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"found", fmt.Sprintf("/api/v1/workflows/%d", id), http.StatusOK},
		{"not found", "/api/v1/workflows/999", http.StatusNotFound},
		{"invalid id", "/api/v1/workflows/abc", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleGetWorkflow(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestWorkflowEnable(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedWorkflow(t, db)

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"valid", fmt.Sprintf("/api/v1/workflows/%d/enable", id), http.StatusOK},
		{"not found", "/api/v1/workflows/999/enable", http.StatusNotFound},
		{"invalid id", "/api/v1/workflows/abc/enable", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("PUT", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleEnableWorkflow(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestWorkflowDisable(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedWorkflow(t, db)

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"valid", fmt.Sprintf("/api/v1/workflows/%d/disable", id), http.StatusOK},
		{"not found", "/api/v1/workflows/999/disable", http.StatusNotFound},
		{"invalid id", "/api/v1/workflows/abc/disable", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("PUT", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleDisableWorkflow(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestWorkflowExecute(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedWorkflow(t, db)

	if err := db.UpdateWorkflowEnabled(id, 1, true); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		url  string
		body string
		want int
	}{
		{"manual trigger", fmt.Sprintf("/api/v1/workflows/%d/execute", id), `{"event":"manual"}`, http.StatusOK},
		{"empty body", fmt.Sprintf("/api/v1/workflows/%d/execute", id), ``, http.StatusOK},
		{"not found", "/api/v1/workflows/999/execute", `{}`, http.StatusNotFound},
		{"invalid id", "/api/v1/workflows/abc/execute", `{}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", tt.url, strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleExecuteWorkflow(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestWorkflowExecuteDisabled(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedWorkflow(t, db)

	// Explicitly disable the workflow (schema defaults to enabled=1).
	if err := db.UpdateWorkflowEnabled(id, 1, false); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("POST", fmt.Sprintf("/api/v1/workflows/%d/execute", id), strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handleExecuteWorkflow disabled status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestWorkflowListExecutions(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/workflows/executions", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListExecutions status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestWorkflowListExecutionsWithFilter(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/workflows/executions?workflow_id=1", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListExecutions with filter status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestWorkflowTemplates(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/workflows/templates", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListWorkflowTemplates status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleListWorkflowTemplates response not valid json array: %v", err)
	}
}

// ---------------------------------------------------------------------------
// EASM routes
// ---------------------------------------------------------------------------

func seedEASMAsset(t *testing.T, db *store.DB) int64 {
	t.Helper()
	asset := &easm.ExternalAsset{
		TenantID: 1,
		Type:     "domain",
		Value:    "example.com",
		Hostname: "example.com",
		Source:   easm.SourceManual,
	}
	id, err := db.InsertExternalAsset(asset)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestEASMListAssets(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	seedEASMAsset(t, db)

	tests := []struct {
		name string
		url  string
	}{
		{"no filter", "/api/v1/easm/assets"},
		{"type filter", "/api/v1/easm/assets?type=domain"},
		{"risk filter", "/api/v1/easm/assets?risk=low"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Errorf("handleListEASMAssets(%s) status = %d, want %d", tt.url, w.Code, http.StatusOK)
			}

			var body map[string]interface{}
			json.Unmarshal(w.Body.Bytes(), &body)
			if _, ok := body["assets"]; !ok {
				t.Error("handleListEASMAssets response missing assets field")
			}
		})
	}
}

func TestEASMAddAsset(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	tests := []struct {
		name string
		body string
		want int
	}{
		{"valid", `{"type":"ip","value":"1.2.3.4"}`, http.StatusCreated},
		{"valid with source", `{"type":"domain","value":"test.com","source":"manual"}`, http.StatusCreated},
		{"invalid json", `{bad}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/v1/easm/assets", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleAddEASMAsset(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestEASMGetAsset(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedEASMAsset(t, db)

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"found", fmt.Sprintf("/api/v1/easm/assets/%d", id), http.StatusOK},
		{"not found", "/api/v1/easm/assets/999", http.StatusNotFound},
		{"invalid id", "/api/v1/easm/assets/abc", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleGetEASMAsset(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestEASMDeleteAsset(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedEASMAsset(t, db)

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"invalid id", "/api/v1/easm/assets/abc", http.StatusBadRequest},
		{"valid delete", fmt.Sprintf("/api/v1/easm/assets/%d", id), http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("DELETE", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleDeleteEASMAsset(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestEASMScoreAsset(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedEASMAsset(t, db)

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"valid", fmt.Sprintf("/api/v1/easm/assets/%d/score", id), http.StatusOK},
		{"not found", "/api/v1/easm/assets/999/score", http.StatusNotFound},
		{"invalid id", "/api/v1/easm/assets/abc/score", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleScoreEASMAsset(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestEASMListCerts(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/easm/certs", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListEASMCerts status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	if _, ok := body["certificates"]; !ok {
		t.Error("handleListEASMCerts response missing certificates field")
	}
}

func TestEASMExpiringCerts(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	tests := []struct {
		name string
		url  string
	}{
		{"default days", "/api/v1/easm/certs/expiring"},
		{"custom days", "/api/v1/easm/certs/expiring?days=7"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Errorf("handleExpiringEASMCerts(%s) status = %d, want %d", tt.url, w.Code, http.StatusOK)
			}

			var body map[string]interface{}
			json.Unmarshal(w.Body.Bytes(), &body)
			if _, ok := body["within_days"]; !ok {
				t.Error("handleExpiringEASMCerts response missing within_days field")
			}
		})
	}
}

func TestEASMListSubdomains(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	tests := []struct {
		name string
		url  string
	}{
		{"no filter", "/api/v1/easm/subdomains"},
		{"domain filter", "/api/v1/easm/subdomains?domain=example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Errorf("handleListEASMSubdomains(%s) status = %d, want %d", tt.url, w.Code, http.StatusOK)
			}

			var body map[string]interface{}
			json.Unmarshal(w.Body.Bytes(), &body)
			if _, ok := body["subdomains"]; !ok {
				t.Error("handleListEASMSubdomains response missing subdomains field")
			}
		})
	}
}

func TestEASMStats(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/easm/stats", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleEASMStats status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestEASMDiscover(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	tests := []struct {
		name string
		body string
		want int
	}{
		{"valid domain", `{"domain":"test.invalid"}`, http.StatusOK},
		{"empty domain", `{"domain":""}`, http.StatusBadRequest},
		{"whitespace domain", `{"domain":"  "}`, http.StatusBadRequest},
		{"missing domain", `{}`, http.StatusBadRequest},
		{"invalid json", `{bad}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			req := httptest.NewRequestWithContext(ctx, "POST", "/api/v1/easm/discover", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleEASMDiscover(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}

			if tt.want == http.StatusOK {
				var body map[string]interface{}
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatalf("failed to parse response: %v", err)
				}
				if _, ok := body["Domain"]; !ok {
					t.Error("response missing Domain field")
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// ITDR routes
// ---------------------------------------------------------------------------

func seedITDRAlert(t *testing.T, db *store.DB) int64 {
	t.Helper()
	alert := &itdr.IdentityAlert{
		TenantID:    1,
		UserID:      "user1",
		ThreatType:  "brute_force",
		Severity:    "high",
		Description: "multiple failed logins",
		RiskScore:   75.0,
	}
	id, err := db.InsertIdentityAlert(alert)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestITDRListAlerts(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	seedITDRAlert(t, db)

	tests := []struct {
		name string
		url  string
	}{
		{"no filter", "/api/v1/itdr/alerts"},
		{"user filter", "/api/v1/itdr/alerts?user=user1"},
		{"severity filter", "/api/v1/itdr/alerts?severity=high"},
		{"unacknowledged", "/api/v1/itdr/alerts?unacknowledged=true"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Errorf("handleListITDRAlerts(%s) status = %d, want %d", tt.url, w.Code, http.StatusOK)
			}

			var body map[string]interface{}
			json.Unmarshal(w.Body.Bytes(), &body)
			if _, ok := body["alerts"]; !ok {
				t.Error("handleListITDRAlerts response missing alerts field")
			}
		})
	}
}

func TestITDRGetAlert(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedITDRAlert(t, db)

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"found", fmt.Sprintf("/api/v1/itdr/alerts/%d", id), http.StatusOK},
		{"not found", "/api/v1/itdr/alerts/999", http.StatusNotFound},
		{"invalid id", "/api/v1/itdr/alerts/abc", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleGetITDRAlert(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestITDRAcknowledgeAlert(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedITDRAlert(t, db)

	tests := []struct {
		name string
		url  string
		body string
		want int
	}{
		{"valid", fmt.Sprintf("/api/v1/itdr/alerts/%d/acknowledge", id), `{"by":"analyst1"}`, http.StatusOK},
		{"missing by", fmt.Sprintf("/api/v1/itdr/alerts/%d/acknowledge", id), `{}`, http.StatusBadRequest},
		{"not found", "/api/v1/itdr/alerts/999/acknowledge", `{"by":"analyst1"}`, http.StatusNotFound},
		{"invalid id", "/api/v1/itdr/alerts/abc/acknowledge", `{"by":"analyst1"}`, http.StatusBadRequest},
		{"invalid json", fmt.Sprintf("/api/v1/itdr/alerts/%d/acknowledge", id), `{bad}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", tt.url, strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleAcknowledgeITDRAlert(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestITDRListEvents(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	evt := &itdr.IdentityEvent{
		TenantID: 1,
		UserID:   "user1",
		Username: "User One",
		Category: "authentication",
		Action:   "login",
		SourceIP: "10.0.0.1",
		Success:  true,
	}
	_, err := db.InsertIdentityEvent(evt)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		url  string
	}{
		{"no filter", "/api/v1/itdr/events"},
		{"user filter", "/api/v1/itdr/events?user=user1"},
		{"with limit", "/api/v1/itdr/events?limit=10"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Errorf("handleListITDREvents(%s) status = %d, want %d", tt.url, w.Code, http.StatusOK)
			}

			var body map[string]interface{}
			json.Unmarshal(w.Body.Bytes(), &body)
			if _, ok := body["events"]; !ok {
				t.Error("handleListITDREvents response missing events field")
			}
		})
	}
}

func TestITDRRecordEvent(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	tests := []struct {
		name string
		body string
		want int
	}{
		{"valid", `{"user_id":"user2","username":"User Two","category":"authentication","action":"login","source_ip":"10.0.0.2","success":true}`, http.StatusCreated},
		{"invalid json", `{bad}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/v1/itdr/events", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleRecordITDREvent(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestITDRGetBaseline(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/itdr/baseline/user1", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("handleGetITDRBaseline no baseline status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestITDRAssessRisk(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	seedITDRAlert(t, db)

	req := httptest.NewRequest("GET", "/api/v1/itdr/risk/user1", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleAssessITDRRisk status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	if body["user_id"] != "user1" {
		t.Errorf("handleAssessITDRRisk user_id = %v, want %q", body["user_id"], "user1")
	}
	score, _ := body["risk_score"].(float64)
	if score <= 0 {
		t.Errorf("handleAssessITDRRisk risk_score = %v, want > 0", score)
	}
}

func TestITDRAssessRiskNoAlerts(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/itdr/risk/unknownuser", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleAssessITDRRisk no alerts status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	score, _ := body["risk_score"].(float64)
	if score != 0 {
		t.Errorf("handleAssessITDRRisk no alerts risk_score = %v, want 0", score)
	}
	if body["risk_level"] != "low" {
		t.Errorf("handleAssessITDRRisk no alerts risk_level = %v, want %q", body["risk_level"], "low")
	}
}

// ---------------------------------------------------------------------------
// Threat intel routes
// ---------------------------------------------------------------------------

func seedThreatFeed(t *testing.T, db *store.DB) int64 {
	t.Helper()
	id, err := db.InsertThreatFeed(1, "test feed", "stix", "https://example.com/feed", "test", 60)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestThreatIntelListFeeds(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	seedThreatFeed(t, db)

	req := httptest.NewRequest("GET", "/api/v1/threatintel/feeds", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListThreatFeeds status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleListThreatFeeds response not valid json array: %v", err)
	}
	if len(body) != 1 {
		t.Errorf("handleListThreatFeeds returned %d, want 1", len(body))
	}
}

func TestThreatIntelListFeedsEmpty(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/threatintel/feeds", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListThreatFeeds empty status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestThreatIntelAddFeed(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	tests := []struct {
		name string
		body string
		want int
	}{
		{"valid", `{"name":"f1","feed_type":"stix","url":"https://example.com"}`, http.StatusCreated},
		{"valid with interval", `{"name":"f2","feed_type":"csv","url":"https://example.com","poll_interval_minutes":30}`, http.StatusCreated},
		{"missing name", `{"feed_type":"stix","url":"https://example.com"}`, http.StatusBadRequest},
		{"missing feed_type", `{"name":"f3","url":"https://example.com"}`, http.StatusBadRequest},
		{"missing url", `{"name":"f4","feed_type":"stix"}`, http.StatusBadRequest},
		{"invalid json", `{bad}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/v1/threatintel/feeds", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleAddThreatFeed(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestThreatIntelDeleteFeed(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedThreatFeed(t, db)

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"invalid id", "/api/v1/threatintel/feeds/abc", http.StatusBadRequest},
		{"not found", "/api/v1/threatintel/feeds/999", http.StatusNotFound},
		{"valid delete", fmt.Sprintf("/api/v1/threatintel/feeds/%d", id), http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("DELETE", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleDeleteThreatFeed(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestThreatIntelSearchIOCs(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	tests := []struct {
		name string
		url  string
	}{
		{"no filter", "/api/v1/threatintel/iocs"},
		{"type filter", "/api/v1/threatintel/iocs?type=ip"},
		{"source filter", "/api/v1/threatintel/iocs?source=spamhaus"},
		{"severity filter", "/api/v1/threatintel/iocs?severity=high"},
		{"with limit", "/api/v1/threatintel/iocs?limit=10"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Errorf("handleSearchThreatIOCs(%s) status = %d, want %d", tt.url, w.Code, http.StatusOK)
			}
		})
	}
}

func TestThreatIntelMatchIOC(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	tests := []struct {
		name string
		body string
		want int
	}{
		{"valid", `{"type":"ip","value":"1.2.3.4"}`, http.StatusOK},
		{"missing type", `{"value":"1.2.3.4"}`, http.StatusBadRequest},
		{"missing value", `{"type":"ip"}`, http.StatusBadRequest},
		{"missing both", `{}`, http.StatusBadRequest},
		{"invalid json", `{bad}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/v1/threatintel/match", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleMatchThreatIOC(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestThreatIntelEnrich(t *testing.T) {
	db := testDB(t)
	seedTestData(t, db)
	srv := NewServer(db)

	tests := []struct {
		name string
		body string
		want int
	}{
		{"valid", `{"finding_id":1,"cve_id":"CVE-2021-44228","asset_ip":"10.0.0.1"}`, http.StatusOK},
		{"missing finding_id", `{"cve_id":"CVE-2021-44228"}`, http.StatusBadRequest},
		{"invalid json", `{bad}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/v1/threatintel/enrich", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleEnrichThreatIntel(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestThreatIntelStats(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/threatintel/stats", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleThreatIOCStats status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	if _, ok := body["total"]; !ok {
		t.Error("handleThreatIOCStats response missing total field")
	}
	if _, ok := body["active"]; !ok {
		t.Error("handleThreatIOCStats response missing active field")
	}
}

func TestThreatIntelPoll(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("POST", "/api/v1/threatintel/poll", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handlePollThreatFeeds status = %d, want %d", w.Code, http.StatusOK)
	}

	var body map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &body)
	if body["status"] != "completed" {
		t.Errorf("handlePollThreatFeeds status = %v, want %q", body["status"], "completed")
	}
	if _, ok := body["feeds_polled"]; !ok {
		t.Error("handlePollThreatFeeds response missing feeds_polled field")
	}
}

// ---------------------------------------------------------------------------
// Integration routes
// ---------------------------------------------------------------------------

func seedIntegration(t *testing.T, db *store.DB) int64 {
	t.Helper()
	id, err := db.InsertIntegration(1, "test jira", "jira", `{"base_url":"https://jira.example.com","project":"SEC","api_token":"tok"}`)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestIntegrationList(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	seedIntegration(t, db)

	req := httptest.NewRequest("GET", "/api/v1/integrations", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListIntegrations status = %d, want %d", w.Code, http.StatusOK)
	}

	var body []interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("handleListIntegrations response not valid json array: %v", err)
	}
	if len(body) != 1 {
		t.Errorf("handleListIntegrations returned %d, want 1", len(body))
	}
}

func TestIntegrationListEmpty(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/api/v1/integrations", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleListIntegrations empty status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestIntegrationCreate(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	tests := []struct {
		name string
		body string
		want int
	}{
		{"valid", `{"name":"my jira","provider":"jira","config":{"base_url":"https://jira.example.com"}}`, http.StatusCreated},
		{"valid slack", `{"name":"my slack","provider":"slack","config":{"webhook_url":"https://hooks.slack.com/x"}}`, http.StatusCreated},
		{"missing name", `{"provider":"jira"}`, http.StatusBadRequest},
		{"missing provider", `{"name":"test"}`, http.StatusBadRequest},
		{"invalid json", `{bad}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/v1/integrations", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleCreateIntegration(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestIntegrationGet(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedIntegration(t, db)

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"found", fmt.Sprintf("/api/v1/integrations/%d", id), http.StatusOK},
		{"not found", "/api/v1/integrations/999", http.StatusNotFound},
		{"invalid id", "/api/v1/integrations/abc", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleGetIntegration(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestIntegrationDelete(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedIntegration(t, db)

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"invalid id", "/api/v1/integrations/abc", http.StatusBadRequest},
		{"not found", "/api/v1/integrations/999", http.StatusNotFound},
		{"valid delete", fmt.Sprintf("/api/v1/integrations/%d", id), http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("DELETE", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleDeleteIntegration(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestIntegrationTestUnsupportedProvider(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	id, err := db.InsertIntegration(1, "custom", "custom", `{}`)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("POST", fmt.Sprintf("/api/v1/integrations/%d/test", id), nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handleTestIntegration unsupported provider status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestIntegrationTestNotFound(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("POST", "/api/v1/integrations/999/test", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("handleTestIntegration not found status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestIntegrationTestInvalidID(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("POST", "/api/v1/integrations/abc/test", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handleTestIntegration invalid id status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestIntegrationSend(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	tests := []struct {
		name string
		url  string
		body string
		want int
	}{
		{"missing title", "/api/v1/integrations/1/send", `{"severity":"high"}`, http.StatusBadRequest},
		{"invalid json", "/api/v1/integrations/1/send", `{bad}`, http.StatusBadRequest},
		{"not found", "/api/v1/integrations/999/send", `{"title":"test alert"}`, http.StatusNotFound},
		{"invalid id", "/api/v1/integrations/abc/send", `{"title":"test"}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", tt.url, strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleSendIntegration(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

func TestIntegrationSendUnsupportedProvider(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	id, err := db.InsertIntegration(1, "custom", "custom", `{}`)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("POST", fmt.Sprintf("/api/v1/integrations/%d/send", id), strings.NewReader(`{"title":"test alert"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("handleSendIntegration unsupported provider status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestIntegrationResults(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	id := seedIntegration(t, db)

	_, err := db.InsertSyncResult(id, "create_ticket", "TICK-1", true, "")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		url  string
		want int
	}{
		{"valid", fmt.Sprintf("/api/v1/integrations/%d/results", id), http.StatusOK},
		{"with limit", fmt.Sprintf("/api/v1/integrations/%d/results?limit=5", id), http.StatusOK},
		{"invalid id", "/api/v1/integrations/abc/results", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Errorf("handleIntegrationResults(%s) status = %d, want %d", tt.name, w.Code, tt.want)
			}
		})
	}
}

// mockNotifier records alerts sent through it.
type mockNotifier struct {
	mu     sync.Mutex
	alerts []notify.Alert
}

func (m *mockNotifier) Send(_ context.Context, a notify.Alert) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.alerts = append(m.alerts, a)
	return nil
}

func (m *mockNotifier) Name() string { return "mock" }

func (m *mockNotifier) Alerts() []notify.Alert {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]notify.Alert, len(m.alerts))
	copy(out, m.alerts)
	return out
}

func TestServerWithoutNotifier(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	// Verify server works without a notifier configured.
	req := httptest.NewRequest("GET", "/api/v1/health", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("health status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestIncidentNotificationOnStatusChange(t *testing.T) {
	db := testDB(t)
	mn := &mockNotifier{}
	srv := NewServer(db, WithNotifier(mn))

	id := seedIncident(t, db)

	tests := []struct {
		name       string
		status     string
		wantNotify bool
	}{
		{"investigating", "investigating", false},
		{"containing", "containing", false},
		{"resolved", "resolved", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(mn.Alerts())
			body := strings.NewReader(fmt.Sprintf(`{"status":"%s"}`, tt.status))
			req := httptest.NewRequest("PUT", fmt.Sprintf("/api/v1/incidents/%d/status", id), body)
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Errorf("status update to %s = %d, want %d", tt.status, w.Code, http.StatusOK)
				return
			}

			after := len(mn.Alerts())
			got := after > before
			if got != tt.wantNotify {
				t.Errorf("notification sent = %v, want %v", got, tt.wantNotify)
			}

			if tt.wantNotify {
				alert := mn.Alerts()[after-1]
				wantTitle := fmt.Sprintf("[Incident #%d] Status changed to %s", id, tt.status)
				if alert.Title != wantTitle {
					t.Errorf("alert title = %q, want %q", alert.Title, wantTitle)
				}
				if alert.Severity != "high" {
					t.Errorf("alert severity = %q, want %q", alert.Severity, "high")
				}
			}
		})
	}
}

func TestIncidentNotificationOnClosed(t *testing.T) {
	db := testDB(t)
	mn := &mockNotifier{}
	srv := NewServer(db, WithNotifier(mn))

	id := seedIncident(t, db)

	// Close directly from open.
	body := strings.NewReader(`{"status":"closed"}`)
	req := httptest.NewRequest("PUT", fmt.Sprintf("/api/v1/incidents/%d/status", id), body)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("close status = %d, want %d", w.Code, http.StatusOK)
		return
	}

	alerts := mn.Alerts()
	if len(alerts) != 1 {
		t.Errorf("alert count = %d, want 1", len(alerts))
		return
	}
	wantTitle := fmt.Sprintf("[Incident #%d] Status changed to closed", id)
	if alerts[0].Title != wantTitle {
		t.Errorf("alert title = %q, want %q", alerts[0].Title, wantTitle)
	}
}

func TestIncidentNoNotificationWithoutNotifier(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db) // no notifier

	id := seedIncident(t, db)

	// Should not panic when resolving without a notifier.
	body := strings.NewReader(`{"status":"closed"}`)
	req := httptest.NewRequest("PUT", fmt.Sprintf("/api/v1/incidents/%d/status", id), body)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("close status = %d, want %d", w.Code, http.StatusOK)
	}
}

// TestEndToEndTenantIsolation is the capstone HTTP-level proof: two customers,
// data created under each, then every cross-tenant access attempt through the
// real middleware → tenant resolver → store stack must be denied. The operator's
// selected tenant is carried by the X-Tenant-ID header (the API-key path), the
// same value the dashboard session carries for browser requests.
func TestEndToEndTenantIsolation(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db, WithAPIKey("test-secret-key"))

	tenA := &model.Tenant{Name: "Customer A", Slug: "cust-a"}
	tenB := &model.Tenant{Name: "Customer B", Slug: "cust-b"}
	var err error
	if tenA.ID, err = db.InsertTenant(tenA); err != nil {
		t.Fatalf("InsertTenant(A) error = %v", err)
	}
	if tenB.ID, err = db.InsertTenant(tenB); err != nil {
		t.Fatalf("InsertTenant(B) error = %v", err)
	}

	// Incident owned by A.
	incID, err2 := db.InsertIncident(tenA.ID, "A-only incident", "secret", "high", "malware")
	if err2 != nil {
		t.Fatalf("InsertIncident() error = %v", err2)
	}

	do := func(method, path, tenantHeader string) (*httptest.ResponseRecorder, map[string]interface{}) {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("X-API-Key", "test-secret-key")
		if tenantHeader != "" {
			req.Header.Set("X-Tenant-ID", tenantHeader)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		var body map[string]interface{}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w, body
	}

	path := "/api/v1/incidents/" + strconv.FormatInt(incID, 10)

	// As Customer A: the incident is visible.
	if w, _ := do("GET", path, strconv.FormatInt(tenA.ID, 10)); w.Code != http.StatusOK {
		t.Errorf("owner GET incident = %d, want 200", w.Code)
	}

	// As Customer B: the incident must NOT be visible (cross-tenant read denied).
	if w, _ := do("GET", path, strconv.FormatInt(tenB.ID, 10)); w.Code != http.StatusNotFound {
		t.Errorf("cross-tenant GET incident = %d, want 404", w.Code)
	}

	// As Customer B: listing incidents must not include A's incident.
	if w, _ := do("GET", "/api/v1/incidents", strconv.FormatInt(tenB.ID, 10)); w.Code == http.StatusOK {
		if strings.Contains(w.Body.String(), "A-only incident") {
			t.Error("cross-tenant list leaked Customer A's incident to Customer B")
		}
	}

	// As Customer A: the list DOES include it (sanity — not a false pass).
	if w, _ := do("GET", "/api/v1/incidents", strconv.FormatInt(tenA.ID, 10)); !strings.Contains(w.Body.String(), "A-only incident") {
		t.Errorf("owner list missing own incident: %s", w.Body.String())
	}

	// Agent operator endpoints: an agent enrolled under A must be invisible and
	// un-controllable from B — covers read, task history, and (most important)
	// cross-tenant command dispatch.
	if _, err := db.InsertAgent(&model.Agent{AgentID: "agent-A", TenantID: tenA.ID, Hostname: "dc-a", Status: "active"}); err != nil {
		t.Fatalf("InsertAgent() error = %v", err)
	}
	for _, p := range []string{"/api/v1/agents/agent-A", "/api/v1/agents/agent-A/task-history"} {
		if w, _ := do("GET", p, strconv.FormatInt(tenB.ID, 10)); w.Code != http.StatusNotFound {
			t.Errorf("cross-tenant GET %s = %d, want 404", p, w.Code)
		}
		if w, _ := do("GET", p, strconv.FormatInt(tenA.ID, 10)); w.Code == http.StatusNotFound {
			t.Errorf("owner GET %s = 404, want found", p)
		}
	}
	// Cross-tenant command dispatch must be refused (not queued to B's endpoint).
	dreq := httptest.NewRequest("POST", "/api/v1/agents/agent-A/tasks", strings.NewReader(`{"command":"run_command","params":"whoami"}`))
	dreq.Header.Set("X-API-Key", "test-secret-key")
	dreq.Header.Set("X-Tenant-ID", strconv.FormatInt(tenB.ID, 10))
	dreq.Header.Set("Content-Type", "application/json")
	dw := httptest.NewRecorder()
	srv.ServeHTTP(dw, dreq)
	if dw.Code != http.StatusNotFound {
		t.Errorf("cross-tenant dispatch = %d, want 404", dw.Code)
	}
}

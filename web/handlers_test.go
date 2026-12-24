package web

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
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

func seedData(t *testing.T, db *store.DB) {
	t.Helper()
	now := time.Now()

	_, err := db.InsertAsset(&model.Asset{
		TenantID:  1,
		Context:   "internal",
		IPAddress: "10.0.0.1",
		Hostname:  "server1",
		OSFamily:  "Windows",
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
		Severity:     "high",
		DiscoveredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDashboardHandler(t *testing.T) {
	db := testDB(t)
	seedData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("dashboard status = %d, want %d", w.Code, http.StatusOK)
	}

	body := w.Body.String()
	if !strings.Contains(body, "Dashboard") {
		t.Error("dashboard response missing 'Dashboard' heading")
	}
	if !strings.Contains(body, "Critical") {
		t.Error("dashboard response missing severity card 'Critical'")
	}
	if !strings.Contains(body, "Top Assets by Risk") {
		t.Error("dashboard response missing 'Top Assets by Risk' section")
	}
	ct := w.Header().Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		t.Errorf("dashboard Content-Type = %q, want text/html", ct)
	}
}

func TestAssetsHandler(t *testing.T) {
	db := testDB(t)
	seedData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/assets", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("assets status = %d, want %d", w.Code, http.StatusOK)
	}

	body := w.Body.String()
	if !strings.Contains(body, "Asset Inventory") {
		t.Error("assets response missing 'Asset Inventory' heading")
	}
	if !strings.Contains(body, "10.0.0.1") {
		t.Error("assets response missing seeded asset IP")
	}
}

func TestFindingsHandler(t *testing.T) {
	db := testDB(t)
	seedData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/findings", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("findings status = %d, want %d", w.Code, http.StatusOK)
	}

	body := w.Body.String()
	if !strings.Contains(body, "Findings") {
		t.Error("findings response missing 'Findings' heading")
	}
	if !strings.Contains(body, "22/tcp ssh OpenSSH 8.9") {
		t.Error("findings response missing seeded finding title")
	}
}

func TestFindingsFilterHandler(t *testing.T) {
	db := testDB(t)
	seedData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/findings?severity=critical", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("findings filter status = %d, want %d", w.Code, http.StatusOK)
	}

	body := w.Body.String()
	// Seeded finding is severity=high, so filtering for critical should not show it
	if strings.Contains(body, "22/tcp ssh OpenSSH 8.9") {
		t.Error("findings critical filter should not show high-severity finding")
	}
}

func TestFindingsPartialHandler(t *testing.T) {
	db := testDB(t)
	seedData(t, db)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/findings?partial=1", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("findings partial status = %d, want %d", w.Code, http.StatusOK)
	}

	body := w.Body.String()
	// Partial should not include the full layout (sidebar)
	if strings.Contains(body, "ZDS Core") {
		t.Error("findings partial response should not include full layout")
	}
	// But should still have the table
	if !strings.Contains(body, "22/tcp ssh OpenSSH 8.9") {
		t.Error("findings partial response missing finding data")
	}
}

func TestScansHandler(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/scans", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("scans status = %d, want %d", w.Code, http.StatusOK)
	}

	body := w.Body.String()
	if !strings.Contains(body, "Scan History") {
		t.Error("scans response missing 'Scan History' heading")
	}
}

func TestADResultsHandler(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/ad-results", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("ad results status = %d, want %d", w.Code, http.StatusOK)
	}

	body := w.Body.String()
	if !strings.Contains(body, "AD Security Assessment") {
		t.Error("ad results response missing 'AD Security Assessment' heading")
	}
}

func TestReportsHandler(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/reports", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("reports status = %d, want %d", w.Code, http.StatusOK)
	}

	body := w.Body.String()
	if !strings.Contains(body, "Reports") {
		t.Error("reports response missing 'Reports' heading")
	}
	if !strings.Contains(body, "Executive PDF") {
		t.Error("reports response missing 'Executive PDF' card")
	}
}

func TestStaticFiles(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/static/htmx.min.js", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("static file status = %d, want %d", w.Code, http.StatusOK)
	}

	body := w.Body.String()
	if !strings.Contains(body, "htmx") {
		t.Error("static file response missing htmx content")
	}
}

func TestAttackpathPageShowsTruncation(t *testing.T) {
	db := testDB(t)
	_, err := db.InsertAnalysisResultWithCoverage(1, "[]", 900, 12, 40, `["web-01"]`, 75, store.AttackPathCoverage{
		Truncated:         true,
		TruncationReasons: "alternate_route_cap",
		ReachablePairs:    400,
		CoveredPairs:      390,
		OmittedPairs:      10,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db)

	req := httptest.NewRequest("GET", "/attackpath", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("attackpath status = %d, want %d", w.Code, http.StatusOK)
	}
	body := w.Body.String()
	for _, want := range []string{
		"Shortest Attack Routes",
		"390/400 pairs",
		"Search limited; additional routes may exist",
		"10 pairs without a stored route",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("attackpath page missing %q", want)
		}
	}
	if strings.Contains(body, "Total Paths") {
		t.Error("attackpath page still says \"Total Paths\", want bounded-route wording")
	}
}

func TestPhase4DashboardBridgeAndAssetsLastSeen(t *testing.T) {
	db := testDB(t)
	seedData(t, db)
	srv := NewServer(db)
	defer srv.Close()

	req := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{`id="zds-network-data"`, `"10.0.0.1"`, `"server1"`, `zds-network-canvas`} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard missing %q", want)
		}
	}

	reqNM := httptest.NewRequest("GET", "/network-map", nil)
	wNM := httptest.NewRecorder()
	srv.mux.ServeHTTP(wNM, reqNM)
	if wNM.Code != http.StatusOK {
		t.Fatalf("GET /network-map = %d, want 200", wNM.Code)
	}
	if !strings.Contains(wNM.Body.String(), "Network Map") || !strings.Contains(wNM.Body.String(), "10.0.0.0/24") {
		t.Error("network map page missing expected heading or subnet")
	}

	reqA := httptest.NewRequest("GET", "/assets", nil)
	wA := httptest.NewRecorder()
	srv.mux.ServeHTTP(wA, reqA)
	if wA.Code != http.StatusOK {
		t.Fatalf("GET /assets = %d, want 200", wA.Code)
	}
	wantDate := time.Now().Format("2006-01-02")
	if !strings.Contains(wA.Body.String(), wantDate) {
		t.Errorf("assets page missing formatted LastSeen date %q", wantDate)
	}
}

func TestPhase4AuditFilterAndPartial(t *testing.T) {
	db := testDB(t)
	if _, err := db.InsertAuditEvent(1, "scan.discover", "u1", "op", "127.0.0.1", "net", "10.0.0.0/24", "discovered hosts", true, "{}"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.InsertAuditEvent(1, "feed.sync", "sys", "poller", "127.0.0.1", "feed", "kev", "synced kev", true, "{}"); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db)
	defer srv.Close()

	req := httptest.NewRequest("GET", "/audit?action=feed.sync&partial=1", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /audit partial = %d, want 200", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, "ZDS Core") {
		t.Error("audit partial should not include full layout")
	}
	if !strings.Contains(body, "synced kev") {
		t.Error("audit partial missing filtered event")
	}
	if strings.Contains(body, "discovered hosts") {
		t.Error("audit partial leaked unfiltered action")
	}
}

func TestPhase4StaticHTMXRealBundle(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	defer srv.Close()

	req := httptest.NewRequest("GET", "/static/htmx.min.js", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /static/htmx.min.js = %d, want 200", w.Code)
	}
	if w.Body.Len() < 10000 {
		t.Errorf("htmx.min.js len = %d, want real vendored bundle (>=10KB)", w.Body.Len())
	}
}

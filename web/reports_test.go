package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReportDownloadEndpoints(t *testing.T) {
	db := testDB(t)
	seedData(t, db)
	srv := NewServer(db)
	defer srv.Close()

	tests := []struct {
		name        string
		path        string
		wantCT      string
		wantContain string
	}{
		{"csv", "/reports/download-csv", "text/csv", "22/tcp ssh OpenSSH 8.9"},
		{"json", "/reports/download-json", "application/json", `"risk_score"`},
		{"oscal_nist", "/reports/download-oscal?framework=nist-171&type=all", "application/json", `"system-security-plan"`},
		{"oscal_cmmc", "/reports/download-oscal?framework=cmmc-l2&type=poam", "application/json", `"plan-of-action-and-milestones"`},
		{"sbom", "/reports/download-sbom", "application/json", `"CycloneDX"`},
		{"csaf", "/reports/download-csaf", "application/json", `"csaf_version"`},
		{"html", "/reports/download-html", "text/html", "ZDS Core Executive Security Report"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200", tc.path, rec.Code)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, tc.wantCT) {
				t.Errorf("Content-Type = %q, want %q", ct, tc.wantCT)
			}
			body := rec.Body.String()
			if !strings.Contains(body, tc.wantContain) {
				t.Errorf("GET %s body missing %q", tc.path, tc.wantContain)
			}
			if tc.wantCT == "application/json" {
				var v any
				if err := json.Unmarshal([]byte(body), &v); err != nil {
					t.Errorf("GET %s invalid JSON: %v", tc.path, err)
				}
			}
		})
	}
}

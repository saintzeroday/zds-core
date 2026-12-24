package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

type calderaRoundTrip func(*http.Request) (*http.Response, error)

func (fn calderaRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestCalderaOverviewIsBoundedAndReadOnly(t *testing.T) {
	valid := `{"schema_version":"1.0","server":"running","abilities":[{"name":"System Information","technique_id":"T1082","tactic":"discovery"}],"problem":""}`
	cases := []struct {
		name, contentType, body string
		status                  int
		wantErr                 bool
	}{
		{"valid", "application/json", valid, 200, false},
		{"wrong content type", "text/html", valid, 200, true},
		{"redirect", "application/json", valid, 302, true},
		{"unknown field", "application/json", strings.Replace(valid, `"server":`, `"extra":1,"server":`, 1), 200, true},
		{"extra json", "application/json", valid + `{}`, 200, true},
		{"oversized", "application/json", strings.Repeat("x", calderaOverviewLimit+1), 200, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: calderaRoundTrip(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet || r.URL.String() != calderaOverviewURL || len(r.Header) != 0 {
					t.Errorf("unexpected backend request: %s %s %#v", r.Method, r.URL, r.Header)
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": []string{tc.contentType}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			got, err := fetchCalderaOverview(context.Background(), client)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error %v", err, tc.wantErr)
			}
			if err == nil && (got.Server != "running" || len(got.Abilities) != 1) {
				t.Fatalf("unexpected overview: %#v", got)
			}
		})
	}
}

func TestCalderaPageRequiresDashboardAuthentication(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db, "test-key")
	request := httptest.NewRequest(http.MethodGet, "/caldera", nil)
	recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusSeeOther && recorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", recorder.Code)
	}
	request = httptest.NewRequest(http.MethodPost, "/caldera", nil)
	request.Header.Set("X-API-Key", "test-key")
	recorder = httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("mutation status = %d", recorder.Code)
	}
}

func TestCalderaPageEscapesAbilityNames(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db)
	request := httptest.NewRequest(http.MethodGet, "/caldera", nil)
	var out strings.Builder
	err := srv.render(&out, request, "caldera.html", map[string]interface{}{
		"Title": "CALDERA", "Nav": "caldera", "Connected": true, "Server": "running", "Job": calderaJob{},
		"Abilities": []calderaAbility{{Name: "<script>alert(1)</script>", TechniqueID: "T1082"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "<script>alert(1)</script>") || !strings.Contains(out.String(), "&lt;script&gt;") {
		t.Fatal("ability name was not HTML escaped")
	}
}

func TestCalderaPageLiveLocalOverview(t *testing.T) {
	if os.Getenv("ZDS_TEST_CALDERA_LIVE") != "1" {
		t.Skip("requires the isolated local CALDERA research server")
	}
	db := testDB(t)
	srv := NewServer(db)
	recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/caldera", nil))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "Connected") || !strings.Contains(recorder.Body.String(), "T1082") {
		t.Fatalf("CALDERA page did not display live inventory: status %d", recorder.Code)
	}
}

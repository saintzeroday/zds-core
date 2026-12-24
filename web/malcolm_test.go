package web

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

func malcolmRequest(t *testing.T, s *Server, asset int64, body []byte) *http.Request {
	t.Helper()
	var data bytes.Buffer
	form := multipart.NewWriter(&data)
	form.WriteField("asset_id", strconv.FormatInt(asset, 10))
	form.WriteField("tenant_id", "1")
	form.WriteField("csrf_token", s.csrfToken("test-session"))
	f, e := form.CreateFormFile("export", "documents.json")
	if e != nil {
		t.Fatal(e)
	}
	f.Write(body)
	form.Close()
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/malcolm/import", &data)
	r.Header.Set("Content-Type", form.FormDataContentType())
	r.Header.Set("Origin", "http://127.0.0.1:8443")
	r.RemoteAddr = "127.0.0.1:1234"
	r.AddCookie(&http.Cookie{Name: "zds_web_session", Value: "test-session"})
	return r
}

func TestMalcolmLiveSyncUsesVerifiedLocalServiceAndSelectedAsset(t *testing.T) {
	b, e := os.ReadFile("../connector/malcolm/testdata/documents.json")
	if e != nil {
		t.Fatal(e)
	}
	partial := false
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Cookie") != "" || r.Header.Get("X-API-Key") != "" {
			t.Error("forwarded browser authority")
		}
		u, p, ok := r.BasicAuth()
		if !ok || u != "synthetic" || p != "separate-synthetic-password" {
			t.Error("missing dedicated upstream authentication")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/mapi/version":
			w.Write([]byte(`{"version":"26.10.0"}`))
		case "/mapi/ready":
			w.Write([]byte(`{"opensearch":true,"pcap_monitor":true,"logstash_lumberjack":true,"logstash_pipelines":true}`))
		case "/mapi/document":
			if !strings.Contains(r.URL.Query().Get("filter"), `"destination.ip":"192.0.2.20"`) {
				t.Error("asset filter missing")
			}
			if partial {
				w.Write(bytes.ReplaceAll(b, []byte(`"timed_out": false`), []byte(`"timed_out": true`)))
			} else {
				w.Write(b)
			}
		default:
			t.Error("unexpected upstream path")
		}
	}))
	defer upstream.Close()
	ca := filepath.Join(t.TempDir(), "test-ca.pem")
	if e = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("ZDS_MALCOLM_URL", upstream.URL)
	t.Setenv("ZDS_MALCOLM_CA_FILE", ca)
	t.Setenv("ZDS_MALCOLM_USERNAME", "synthetic")
	t.Setenv("ZDS_MALCOLM_PASSWORD", "separate-synthetic-password")
	db := testDB(t)
	asset, e := db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: "192.0.2.20"})
	if e != nil {
		t.Fatal(e)
	}
	s := NewServer(db, "test-key")
	s.sessions["test-session"] = &webSession{created: time.Now(), tenantID: 1}
	request := func() *http.Request {
		v := url.Values{"tenant_id": {"1"}, "asset_id": {strconv.FormatInt(asset, 10)}, "csrf_token": {s.csrfToken("test-session")}, "direction": {"destination"}, "from": {"2026-11-10T12:00:00Z"}, "to": {"2026-11-10T13:00:00Z"}}
		r := httptest.NewRequest("POST", "http://127.0.0.1:8443/malcolm/sync", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://127.0.0.1:8443")
		r.RemoteAddr = "127.0.0.1:1234"
		r.AddCookie(&http.Cookie{Name: "zds_web_session", Value: "test-session"})
		return r
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, request())
	if w.Code != 303 {
		t.Fatalf("sync: %d %s", w.Code, w.Body.String())
	}
	location := w.Header().Get("Location")
	pageRequest := httptest.NewRequest("GET", location, nil)
	pageRequest.AddCookie(&http.Cookie{Name: "zds_web_session", Value: "test-session"})
	page := httptest.NewRecorder()
	s.Handler().ServeHTTP(page, pageRequest)
	for _, retained := range []string{`value="2026-11-10T12:00:00Z"`, `value="2026-11-10T13:00:00Z"`, fmt.Sprintf(`<option value="%d" selected>192.0.2.20`, asset)} {
		if page.Code != 200 || !strings.Contains(page.Body.String(), retained) {
			t.Fatalf("results page lost search selection %q: %d", retained, page.Code)
		}
	}
	findings, e := db.ListFindingsByTenant(1)
	if e != nil || len(findings) != 1 {
		t.Fatal("live sync did not create normal finding")
	}
	partial = true
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, request())
	if w.Code != 502 || !strings.Contains(w.Body.String(), "incomplete or unknown") {
		t.Fatal("partial live search was not refused")
	}
	if !strings.Contains(w.Body.String(), `value="2026-11-10T12:00:00Z"`) {
		t.Fatal("failed search lost the selected time window")
	}
	history, e := db.ListMalcolmBatches(1)
	if e != nil || len(history) != 1 {
		t.Fatal("failed live search changed evidence")
	}
}

func TestMalcolmBrowserImportFindingsAndScopedExport(t *testing.T) {
	t.Setenv("ZDS_MALCOLM_URL", "")
	db := testDB(t)
	s := NewServer(db, "test-key")
	s.sessions["test-session"] = &webSession{created: time.Now(), tenantID: 1}
	asset, e := db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: "192.0.2.20", Hostname: "synthetic"})
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile("../connector/malcolm/testdata/documents.json")
	if e != nil {
		t.Fatal(e)
	}
	pageRequest := httptest.NewRequest("GET", "/malcolm", nil)
	pageRequest.AddCookie(&http.Cookie{Name: "zds_web_session", Value: "test-session"})
	pageResponse := httptest.NewRecorder()
	s.Handler().ServeHTTP(pageResponse, pageRequest)
	if !strings.Contains(pageResponse.Body.String(), fmt.Sprintf(`<option value="%d">192.0.2.20`, asset)) {
		t.Fatal("customer asset missing from import selector")
	}
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, malcolmRequest(t, s, asset, b))
		if w.Code != 303 || w.Header().Get("Location") != "/malcolm?batch=1" {
			t.Fatalf("import response %d %s", w.Code, w.Body.String())
		}
	}
	findings, e := db.ListFindingsByTenant(1)
	if e != nil || len(findings) != 1 {
		t.Fatal("findings not imported idempotently")
	}
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(&http.Cookie{Name: "zds_web_session", Value: "test-session"})
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	page := get("/malcolm?batch=1")
	if page.Code != 200 || !strings.Contains(page.Body.String(), "Synthetic lab detection") || !strings.Contains(page.Body.String(), "Csynthetic") {
		t.Fatalf("page missing evidence: %d %s", page.Code, page.Body.String())
	}
	export := get("/malcolm/exports/1")
	if export.Code != 200 || !bytes.Equal(export.Body.Bytes(), b) || export.Header().Get("X-Content-SHA256") == "" {
		t.Fatal("original export missing")
	}
	s.sessions["test-session"].tenantID = 2
	if foreign := get("/malcolm/exports/1"); foreign.Code != 404 {
		t.Fatal("cross tenant export accessible")
	}
	if page := get("/malcolm?batch=1"); strings.Contains(page.Body.String(), "Synthetic lab detection") {
		t.Fatal("cross tenant evidence rendered")
	}
}

func TestMalcolmImportAuthorizationAndStaleTenant(t *testing.T) {
	t.Setenv("ZDS_MALCOLM_URL", "")
	s := NewServer(testDB(t), "test-key")
	s.sessions["test-session"] = &webSession{created: time.Now(), tenantID: 1}
	b, e := os.ReadFile("../connector/malcolm/testdata/documents.json")
	if e != nil {
		t.Fatal(e)
	}
	cases := []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"remote", func(r *http.Request) { r.RemoteAddr = "192.0.2.2:1234" }, 403},
		{"cross origin", func(r *http.Request) { r.Header.Set("Origin", "https://evil.invalid") }, 403},
		{"DNS rebinding host", func(r *http.Request) { r.Host = "evil.invalid:8443" }, 403},
		{"no session", func(r *http.Request) { r.Header.Del("Cookie"); r.Header.Set("X-API-Key", "test-key") }, 403},
		{"bad csrf", func(r *http.Request) { r.Header.Set("X-CSRF-Token", "wrong") }, 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := malcolmRequest(t, s, 1, b)
			tc.change(r)
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d", w.Code, tc.status)
			}
		})
	}
	s.sessions["test-session"].tenantID = 2
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, malcolmRequest(t, s, 1, b))
	if w.Code != 409 {
		t.Fatalf("stale tenant = %d", w.Code)
	}
}

func TestMalcolmEscapesUpstreamStrings(t *testing.T) {
	t.Setenv("ZDS_MALCOLM_URL", "")
	db := testDB(t)
	s := NewServer(db, "test-key")
	asset, e := db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: "192.0.2.20"})
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile("../connector/malcolm/testdata/documents.json")
	if e != nil {
		t.Fatal(e)
	}
	b = bytes.ReplaceAll(b, []byte("Synthetic lab detection"), []byte("<script>attack()</script>"))
	result, e := db.ImportMalcolm(1, asset, b)
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("GET", fmt.Sprintf("/malcolm?batch=%d", result.BatchID), nil)
	r.Header.Set("X-API-Key", "test-key")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 || strings.Contains(w.Body.String(), "<script>attack()</script>") || !strings.Contains(w.Body.String(), "&lt;script&gt;") {
		t.Fatal("upstream text was not escaped")
	}
}

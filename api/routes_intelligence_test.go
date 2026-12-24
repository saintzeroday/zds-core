package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/auth"
	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/intelligence"
	"github.com/saintzeroday/zds-core/model"
)

func TestIntelligenceAPIExistingAssetFlow(t *testing.T) {
	db := testDB(t)
	if _, err := db.InsertTenant(&model.Tenant{Name: "Other", Slug: "other"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetModule(1, "easm", true); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../intelligence/testdata/shodan.json")
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, IPAddress: "203.0.113.42", ShodanData: string(raw)})
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(db, WithAPIKey("synthetic-test-key"))
	defer s.cancel()
	path := "/api/v1/easm/assets/" + strconv.FormatInt(id, 10) + "/intelligence"
	call := func(method, tenant, origin string, intent bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("X-API-Key", "synthetic-test-key")
		r.Header.Set("X-Tenant-ID", tenant)
		if intent {
			r.Header.Set("X-ZDS-Intelligence", "snapshot")
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, r)
		return w
	}
	if w := call("POST", "1", "", false); w.Code != 403 {
		t.Fatal("missing intent accepted", w.Code)
	}
	if w := call("POST", "1", "https://attacker.test", true); w.Code != 403 {
		t.Fatal("foreign origin accepted", w.Code)
	}
	if w := call("POST", "1", "", true); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call("POST", "1", "", true); w.Code != 200 || !strings.Contains(w.Body.String(), `"created": false`) {
		t.Fatal("duplicate capture", w.Body.String())
	}
	w := call("GET", "1", "", false)
	var g intelligence.Graph
	if err = json.Unmarshal(w.Body.Bytes(), &g); err != nil || w.Code != 200 || len(g.Findings) != 2 {
		t.Fatal("graph API", w.Code, err)
	}
	if strings.Contains(w.Body.String(), `"data":`) {
		t.Fatal("raw banners exposed")
	}
	if err = db.SetModule(2, "easm", true); err != nil {
		t.Fatal(err)
	}
	if w = call("GET", "2", "", false); w.Code != 404 {
		t.Fatal("other tenant read graph", w.Code)
	}
	if w = call("POST", "2", "", true); w.Code != 404 {
		t.Fatal("other tenant imported source", w.Code)
	}
	if err = db.SetModule(1, "easm", false); err != nil {
		t.Fatal(err)
	}
	if w = call("GET", "1", "", false); w.Code != 404 {
		t.Fatal("disabled module read graph", w.Code)
	}
}

func TestIntelligenceNamedAuthenticationAuditBinding(t *testing.T) {
	for _, mode := range []string{"session", "jwt"} {
		t.Run(mode, func(t *testing.T) {
			db := testDB(t)
			if _, err := db.InsertTenant(&model.Tenant{Name: "Other", Slug: "other"}); err != nil {
				t.Fatal(err)
			}
			for _, tenant := range []int64{1, 2} {
				if err := db.SetModule(tenant, "easm", true); err != nil {
					t.Fatal(err)
				}
			}
			own, err := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, IPAddress: "203.0.113.42"})
			if err != nil {
				t.Fatal(err)
			}
			foreign, err := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 2, IPAddress: "198.51.100.57"})
			if err != nil {
				t.Fatal(err)
			}
			mgr := newMockAuthManager()
			_, session, err := mgr.CreateSession(1, 2, "", "")
			if err != nil {
				t.Fatal(err)
			}
			jwt, err := auth.GenerateJWT(auth.Claims{UserID: 1, TenantID: 2, ExpiresAt: time.Now().Add(time.Hour).Unix()}, mgr.JWTSecret())
			if err != nil {
				t.Fatal(err)
			}
			s := NewServer(db, WithAuthManager(mgr))
			defer s.cancel()
			call := func(method, path, body string) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(method, path, strings.NewReader(body))
				if mode == "session" {
					r.AddCookie(&http.Cookie{Name: "zds_session", Value: session})
				} else {
					r.Header.Set("Authorization", "Bearer "+jwt)
				}
				r.Header.Set("X-Tenant-ID", "2")
				r.Header.Set("X-ZDS-Intelligence", "snapshot")
				w := httptest.NewRecorder()
				s.mux.ServeHTTP(w, r)
				return w
			}
			for _, suffix := range []string{"", "/intelligence"} {
				if w := call("GET", "/api/v1/easm/assets/"+strconv.FormatInt(foreign, 10)+suffix, ""); w.Code != 404 {
					t.Fatalf("foreign read: %d %s", w.Code, w.Body)
				}
			}
			if w := call("POST", "/api/v1/easm/assets/"+strconv.FormatInt(own, 10)+"/intelligence", `{"tenant_id":2,"actor":"forged"}`); w.Code != 201 {
				t.Fatalf("own snapshot: %d %s", w.Code, w.Body)
			}
			// Exercise the existing EASM mutation and its generic audit, not only the new endpoint.
			w := call("POST", "/api/v1/easm/assets", `{"tenant_id":2,"type":"subdomain","value":"synthetic.example.test"}`)
			var asset easm.ExternalAsset
			if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &asset) != nil || asset.TenantID != 1 {
				t.Fatalf("legacy write escaped: %d %s", w.Code, w.Body)
			}
			events, err := db.ListAuditEvents(1, 100)
			if err != nil {
				t.Fatal(err)
			}
			custody, legacy := false, false
			for _, event := range events {
				if event.Action == "intelligence.snapshot" {
					custody = event.UserID == "user:1" && event.Success
				}
				if event.Resource == "/api/v1/easm/assets" {
					legacy = event.UserID == "1" && event.Success
				}
			}
			if !custody || !legacy {
				t.Fatalf("missing bound audit: custody=%v legacy=%v", custody, legacy)
			}
			other, err := db.ListAuditEvents(2, 100)
			if err != nil || len(other) != 0 {
				t.Fatal("audit escaped tenant", err)
			}
			mgr.users[1].TenantID = 0
			if w := call("POST", "/api/v1/easm/assets/"+strconv.FormatInt(own, 10)+"/intelligence", ""); w.Code != 403 {
				t.Fatal("missing stored tenant accepted", w.Code)
			}
		})
	}
}

func TestIntelligenceAccessDenials(t *testing.T) {
	db := testDB(t)
	if err := db.SetModule(1, "easm", true); err != nil {
		t.Fatal(err)
	}
	s := NewServer(db, WithAPIKey("synthetic-test-key"))
	defer s.cancel()
	for _, tc := range []struct {
		name, method, id, key, site string
		want                        int
	}{
		{"missing auth read", "GET", "1", "", "", 401},
		{"missing auth capture", "POST", "1", "", "", 401},
		{"missing asset read", "GET", "999", "synthetic-test-key", "", 404},
		{"missing asset capture", "POST", "999", "synthetic-test-key", "", 404},
		{"invalid id", "GET", "-1", "synthetic-test-key", "", 400},
		{"cross site", "POST", "1", "synthetic-test-key", "cross-site", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/api/v1/easm/assets/"+tc.id+"/intelligence", nil)
			r.Header.Set("X-API-Key", tc.key)
			r.Header.Set("X-ZDS-Intelligence", "snapshot")
			r.Header.Set("Sec-Fetch-Site", tc.site)
			w := httptest.NewRecorder()
			s.mux.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("got %d want %d: %s", w.Code, tc.want, w.Body)
			}
		})
	}
	if err := db.SetModule(1, "easm", false); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/easm/assets/1/intelligence"} {
		r := httptest.NewRequest("POST", path, nil)
		r.Header.Set("X-API-Key", "synthetic-test-key")
		r.Header.Set("X-ZDS-Intelligence", "snapshot")
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, r)
		if w.Code != 404 {
			t.Fatal("disabled module capture", w.Code)
		}
	}
}

func TestIntelligenceNamedUserCannotSelectAnotherTenant(t *testing.T) {
	db := testDB(t)
	if _, err := db.InsertTenant(&model.Tenant{Name: "Other", Slug: "other"}); err != nil {
		t.Fatal(err)
	}
	mgr := newMockAuthManager()
	for _, tid := range []int64{1, 2} {
		if err := db.SetModule(tid, "easm", true); err != nil {
			t.Fatal(err)
		}
	}
	id, err := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 2, IPAddress: "203.0.113.42"})
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := mgr.CreateSession(1, 1, "", "")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(db, WithAuthManager(mgr))
	defer s.cancel()
	path := "/api/v1/easm/assets/" + strconv.FormatInt(id, 10) + "/intelligence"
	r := httptest.NewRequest("POST", path, nil)
	r.AddCookie(&http.Cookie{Name: "zds_session", Value: token})
	r.Header.Set("X-Tenant-ID", "2")
	r.Header.Set("X-ZDS-Intelligence", "snapshot")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatal("named user escaped stored tenant", w.Code, w.Body.String())
	}
	events, err := db.ListAuditEvents(2, 100)
	if err != nil || len(events) != 0 {
		t.Fatal("named-user denial written into another tenant audit", err)
	}
	legacy := httptest.NewRequest("GET", "/api/v1/easm/assets/"+strconv.FormatInt(id, 10), nil)
	legacy.AddCookie(&http.Cookie{Name: "zds_session", Value: token})
	legacy.Header.Set("X-Tenant-ID", "2")
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, legacy)
	if w.Code != 404 {
		t.Fatal("named user escaped tenant through existing EASM route", w.Code)
	}
	mgr.users[1].Role = auth.RoleViewer
	r = httptest.NewRequest("POST", path, nil)
	r.AddCookie(&http.Cookie{Name: "zds_session", Value: token})
	r.Header.Set("X-ZDS-Intelligence", "snapshot")
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("viewer mutation allowed", w.Code)
	}
}

func TestIntelligenceWebSessionAndCSRF(t *testing.T) {
	db := testDB(t)
	if _, err := db.InsertTenant(&model.Tenant{Name: "Other", Slug: "other"}); err != nil {
		t.Fatal(err)
	}
	id, err := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, IPAddress: "203.0.113.42"})
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(db, WithAPIKey("synthetic-test-key"), WithWebEnabled())
	defer s.cancel()
	login := httptest.NewRequest("POST", "/login", strings.NewReader("key=synthetic-test-key"))
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, login)
	var session *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == "zds_web_session" {
			session = c
		}
	}
	if session == nil {
		t.Fatal("no Core web session", w.Code)
	}
	foreign, err := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 2, IPAddress: "198.51.100.57"})
	if err != nil {
		t.Fatal(err)
	}
	for _, missing := range []int64{foreign, 999} {
		r := httptest.NewRequest("GET", "/easm/graph/"+strconv.FormatInt(missing, 10), nil)
		r.AddCookie(session)
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, r)
		if w.Code != 404 {
			t.Fatal("web page exposed foreign or missing asset", w.Code)
		}
	}
	page := httptest.NewRequest("GET", "/easm/graph/"+strconv.FormatInt(id, 10), nil)
	page.AddCookie(session)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, page)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Capture saved record") {
		t.Fatal("graph not mounted in Core", w.Code, w.Body.String())
	}
	path := "/api/v1/easm/assets/" + strconv.FormatInt(id, 10) + "/intelligence"
	for _, valid := range []bool{false, true} {
		r := httptest.NewRequest("POST", path, nil)
		r.AddCookie(session)
		r.Header.Set("X-ZDS-Intelligence", "snapshot")
		if valid {
			r.Header.Set("X-CSRF-Token", s.webServer.CSRFToken(page))
		}
		w = httptest.NewRecorder()
		s.mux.ServeHTTP(w, r)
		want := 403
		if valid {
			want = 201
		}
		if w.Code != want {
			t.Fatal("csrf gate", valid, w.Code, w.Body.String())
		}
	}
	if err := db.SetModule(1, "easm", false); err != nil {
		t.Fatal(err)
	}
	// Web entitlement caching is existing Core behavior; this fresh server reads
	// the disabled entitlement without relying on a previous render's cache.
	disabled := NewServer(db, WithAPIKey("synthetic-test-key"), WithWebEnabled())
	defer disabled.cancel()
	login = httptest.NewRequest("POST", "/login", strings.NewReader("key=synthetic-test-key"))
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	disabled.mux.ServeHTTP(w, login)
	r := httptest.NewRequest("GET", "/easm/graph/"+strconv.FormatInt(id, 10), nil)
	for _, c := range w.Result().Cookies() {
		if c.Name == "zds_web_session" {
			r.AddCookie(c)
		}
	}
	w = httptest.NewRecorder()
	disabled.mux.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatal("disabled web module allowed graph", w.Code)
	}
}

func TestIntelligenceRequiresAuthenticationEvenInLegacyNoAuthMode(t *testing.T) {
	s := NewServer(testDB(t))
	defer s.cancel()
	for _, method := range []string{"GET", "POST"} {
		r := httptest.NewRequest(method, "/api/v1/easm/assets/1/intelligence", nil)
		r.Header.Set("X-ZDS-Intelligence", "snapshot")
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, r)
		if w.Code != 401 {
			t.Fatal("unauthenticated access", method, w.Code)
		}
	}
}

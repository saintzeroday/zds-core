package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMalcolmMountedRoutesAndAuthentication(t *testing.T) {
	t.Setenv("ZDS_MALCOLM_URL", "")
	s := NewServer(testDB(t), WithAPIKey("synthetic-key"), WithWebEnabled())
	for _, path := range []string{"/malcolm", "/malcolm/exports/1"} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s unauthenticated status = %d", path, w.Code)
		}
	}
	r := httptest.NewRequest("GET", "/malcolm", nil)
	r.Header.Set("X-API-Key", "synthetic-key")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Import analysis results") {
		t.Fatalf("mounted page = %d", w.Code)
	}
	for _, path := range []string{"/malcolm/sync", "/malcolm/runtime/start", "/malcolm/runtime/stop", "/malcolm/runtime/check"} {
		r = httptest.NewRequest("POST", path, nil)
		r.Header.Set("X-API-Key", "synthetic-key")
		w = httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("API key bypassed local action approval at %s: %d", path, w.Code)
		}
	}
}

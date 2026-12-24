package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestCalderaWebRouteRequiresAuthentication(t *testing.T) {
	srv := NewServer(testDB(t), WithAPIKey("test-key"), WithWebEnabled())
	recorder := httptest.NewRecorder()
	srv.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/caldera", nil))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated CALDERA page status = %d, want 401", recorder.Code)
	}
}

func TestCalderaWebRouteLiveLocalOverview(t *testing.T) {
	if os.Getenv("ZDS_TEST_CALDERA_LIVE") != "1" {
		t.Skip("requires the isolated local CALDERA research server")
	}
	srv := NewServer(testDB(t), WithAPIKey("test-key"), WithWebEnabled())
	request := httptest.NewRequest(http.MethodGet, "/caldera", nil)
	request.Header.Set("X-API-Key", "test-key")
	recorder := httptest.NewRecorder()
	srv.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "Connected") || !strings.Contains(recorder.Body.String(), "T1082") {
		t.Fatalf("CALDERA route did not display live inventory: status %d", recorder.Code)
	}
}

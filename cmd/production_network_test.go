package cmd

import (
	"net/http/httptest"
	"testing"
)

func TestProductionIngressAndSurfaceDenials(t *testing.T) {
	s := &stagingRuntime{}
	for _, tc := range []struct {
		name, surface, path, peer, header string
		want                              int
	}{
		{"external-peer", "api", "/api/v1/assets", "192.0.2.1:123", "", 403},
		{"forwarded", "api", "/api/v1/assets", "127.0.0.1:123", "Forwarded", 400},
		{"xff", "api", "/api/v1/assets", "127.0.0.1:123", "X-Forwarded-For", 400},
		{"health-route", "api", "/readyz", "127.0.0.1:123", "", 404},
		{"admin-route", "api", "/api/v1/staging/control", "127.0.0.1:123", "", 404},
		{"api-on-admin", "admin", "/api/v1/assets", "127.0.0.1:123", "", 404},
		{"api-on-health", "health", "/api/v1/assets", "127.0.0.1:123", "", 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.path, nil)
			r.RemoteAddr = tc.peer
			if tc.header != "" {
				r.Header.Set(tc.header, "127.0.0.1")
			}
			w := httptest.NewRecorder()
			s.networkHandler(tc.surface).ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d", w.Code)
			}
		})
	}
}

package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/shadowai"
)

func TestShadowAIMalformedStatusRequestsDoNotMutate(t *testing.T) {
	for _, action := range []string{"approve", "block"} {
		for _, body := range []string{`{"by":"synthetic"`, `{"by":"one","by":"two"}`, `{"by":"one","By":"two"}`, `{"by":"one"} {"by":"two"}`, `{"unknown":{"x":1,"x":2}}`, "{\"by\":\"\xff\"}", `{"by":"` + strings.Repeat("x", 64<<10) + `"}`} {
			t.Run(action+fmt.Sprint(len(body)), func(t *testing.T) {
				db := testDB(t)
				now := time.Now()
				d := &shadowai.Discovery{TenantID: 1, AssetID: 1, CatalogID: 1, ToolName: "synthetic", Category: shadowai.CategoryLocalLLM, Source: shadowai.SourceOpenPort, Status: shadowai.StatusPendingReview, FirstSeen: now, LastSeen: now}
				id, _, err := db.UpsertShadowAIDiscovery(d)
				if err != nil {
					t.Fatal(err)
				}
				srv := NewServer(db, WithAPIKey("synthetic-key"))
				req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/shadowai/discoveries/%d/%s", id, action), strings.NewReader(body))
				req.Header.Set("X-API-Key", "synthetic-key")
				w := httptest.NewRecorder()
				srv.ServeHTTP(w, req)
				if w.Code != http.StatusBadRequest {
					t.Errorf("status=%d, want 400", w.Code)
				}
				got, err := db.GetShadowAIDiscovery(id, 1)
				if err != nil || got == nil {
					t.Fatalf("discovery=%+v err=%v", got, err)
				}
				if got.Status != shadowai.StatusPendingReview {
					t.Errorf("malformed request mutated status to %q", got.Status)
				}
			})
		}
	}
}

func TestShadowAIStatusEmptyBodyAndAuthorization(t *testing.T) {
	for _, action := range []string{"approve", "block"} {
		t.Run(action, func(t *testing.T) {
			db := testDB(t)
			now := time.Now()
			d := &shadowai.Discovery{TenantID: 1, AssetID: 1, CatalogID: 1, ToolName: "synthetic", Category: shadowai.CategoryLocalLLM, Source: shadowai.SourceOpenPort, Status: shadowai.StatusPendingReview, FirstSeen: now, LastSeen: now}
			id, _, err := db.UpsertShadowAIDiscovery(d)
			if err != nil {
				t.Fatal(err)
			}
			srv := NewServer(db, WithAPIKey("synthetic-key"))
			path := fmt.Sprintf("/api/v1/shadowai/discoveries/%d/%s", id, action)
			unauthorized := httptest.NewRecorder()
			srv.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodPost, path, strings.NewReader("")))
			if unauthorized.Code != http.StatusUnauthorized {
				t.Fatalf("unauthorized status=%d", unauthorized.Code)
			}
			got, err := db.GetShadowAIDiscovery(id, 1)
			if err != nil || got == nil || got.Status != shadowai.StatusPendingReview {
				t.Fatalf("unauthorized mutation: %+v err=%v", got, err)
			}
			request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(""))
			request.Header.Set("X-API-Key", "synthetic-key")
			accepted := httptest.NewRecorder()
			srv.ServeHTTP(accepted, request)
			if accepted.Code != http.StatusOK {
				t.Fatalf("empty body status=%d body=%s", accepted.Code, accepted.Body.String())
			}
			got, err = db.GetShadowAIDiscovery(id, 1)
			want := shadowai.StatusApproved
			if action == "block" {
				want = shadowai.StatusUnauthorized
			}
			if err != nil || got == nil || got.Status != want {
				t.Fatalf("empty-body outcome=%+v err=%v", got, err)
			}
		})
	}
}

func TestShadowAIAcknowledgementLegacyBodies(t *testing.T) {
	for _, body := range []string{`{"by":"synthetic"}`, `{"By":"synthetic","extension":true}`, `null`, "   "} {
		t.Run(fmt.Sprint(len(body)), func(t *testing.T) {
			db := testDB(t)
			now := time.Now()
			d := &shadowai.Discovery{TenantID: 1, AssetID: 1, CatalogID: 1, ToolName: "synthetic", Category: shadowai.CategoryLocalLLM, Source: shadowai.SourceOpenPort, Status: shadowai.StatusPendingReview, FirstSeen: now, LastSeen: now}
			id, _, err := db.UpsertShadowAIDiscovery(d)
			if err != nil {
				t.Fatal(err)
			}
			srv := NewServer(db, WithAPIKey("synthetic-key"))
			req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/shadowai/discoveries/%d/approve", id), strings.NewReader(body))
			req.Header.Set("X-API-Key", "synthetic-key")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			got, err := db.GetShadowAIDiscovery(id, 1)
			if err != nil || got == nil || got.Status != shadowai.StatusApproved {
				t.Fatalf("discovery=%+v err=%v", got, err)
			}
			if strings.Contains(body, "synthetic") && got.AcknowledgedBy != "synthetic" {
				t.Fatalf("acknowledged_by=%q", got.AcknowledgedBy)
			}
		})
	}
}

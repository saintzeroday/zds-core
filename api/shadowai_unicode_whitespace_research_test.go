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

func TestResearchShadowAIUnicodeWhitespaceMustNotMutate(t *testing.T) {
	for _, action := range []string{"approve", "block"} {
		for _, body := range []string{"\u00a0", "\u2003"} {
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
				got, err := db.GetShadowAIDiscovery(id, 1)
				if err != nil || got == nil {
					t.Fatalf("discovery=%+v err=%v", got, err)
				}
				if w.Code != http.StatusBadRequest || got.Status != shadowai.StatusPendingReview {
					t.Fatalf("invalid JSON whitespace status=%d mutated_status=%q", w.Code, got.Status)
				}
			})
		}
	}
}

func TestShadowAIJSONWhitespaceRemainsEmptyBody(t *testing.T) {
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
			req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/shadowai/discoveries/%d/%s", id, action), strings.NewReader(" \t\r\n"))
			req.Header.Set("X-API-Key", "synthetic-key")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)
			got, err := db.GetShadowAIDiscovery(id, 1)
			if err != nil || got == nil {
				t.Fatalf("discovery=%+v err=%v", got, err)
			}
			want := shadowai.StatusApproved
			if action == "block" {
				want = shadowai.StatusUnauthorized
			}
			if w.Code != http.StatusOK || got.Status != want {
				t.Fatalf("legacy whitespace status=%d state=%q", w.Code, got.Status)
			}
		})
	}
}

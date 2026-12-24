package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/auth"
)

func TestStagingRoutesExclusiveIdentity(t *testing.T) {
	db := testDB(t)
	users := map[int64]*auth.User{}
	principals := map[int64]auth.StagingPrincipal{}
	for i, kind := range []auth.PrincipalKind{auth.PrincipalHuman, auth.PrincipalService, auth.PrincipalAgent, auth.PrincipalTool, auth.PrincipalHuman, auth.PrincipalHuman} {
		id := int64(i + 1)
		role := auth.RoleAPIOnly
		if id == 1 || id == 6 {
			role = auth.RoleAdmin
		}
		principals[id] = auth.StagingPrincipal{Kind: kind, Role: role}
		users[id] = &auth.User{ID: id, TenantID: 7, Role: role, Status: auth.StatusActive}
	}
	var audits atomic.Int64
	verifier, err := auth.NewStagingVerifier(auth.StagingVerifierConfig{Secret: []byte(strings.Repeat("fixture-key-", 4)), TenantID: 7, Environment: "staging-local", Issuer: "fixture", Audience: "runtime", MaxTTL: time.Minute, Principals: principals, ResolveUser: func(_ context.Context, id int64) (*auth.User, error) { return users[id], nil }, IsRevoked: func(context.Context, string) (bool, error) { return false, nil }, Audit: func(context.Context, auth.StagingIdentityEvent) error { audits.Add(1); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	tokens := map[string]string{}
	for id, p := range principals {
		token, err := verifier.Issue(context.Background(), id, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		name := string(p.Kind)
		if id == 5 {
			name = "viewer"
		}
		if id == 6 {
			name = "disabled"
		}
		tokens[name] = token
	}
	users[6].Status = auth.StatusDisabled
	var calls atomic.Int64
	handler := func(w http.ResponseWriter, r *http.Request) {
		u := StagingUser(r)
		if u == nil || u.TenantID != 7 || tenantID(r) != 7 {
			t.Error("verified tenant/user not propagated")
		}
		calls.Add(1)
		w.WriteHeader(204)
	}
	routes := []StagingRoute{{Pattern: "GET /livez", Kind: "health", Handler: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }}, {Pattern: "GET /readyz", Kind: "health", Handler: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }}, {Pattern: "GET /api/v1/staging/fake-health", Kind: "health", Handler: handler}}
	for _, kind := range []string{"human", "service", "agent", "tool"} {
		routes = append(routes, StagingRoute{Pattern: "POST /api/v1/staging/" + kind, Kind: kind, Handler: handler})
	}
	routes = append(routes, StagingRoute{Pattern: "GET /api/v1/staging/unimplemented", Kind: "human"})
	s := NewServer(db, WithAPIKey("legacy-fixture-key"), WithStagingRoutes(func(ctx context.Context, token, kind string) (*auth.User, error) {
		v, err := verifier.Verify(ctx, token, auth.PrincipalKind(kind))
		if err != nil {
			return nil, err
		}
		return v.User, nil
	}, routes))
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	for _, tc := range []struct {
		name, method, path, principal, tenant, legacy string
		want                                          int
		effect                                        bool
	}{
		{"human", "POST", "/api/v1/staging/human", "human", "", "", 204, true},
		{"service", "POST", "/api/v1/staging/service", "service", "7", "", 204, true},
		{"agent", "POST", "/api/v1/staging/agent", "agent", "", "", 204, true},
		{"tool", "POST", "/api/v1/staging/tool", "tool", "", "", 204, true},
		{"anonymous", "POST", "/api/v1/staging/human", "", "", "", 401, false},
		{"api-key-no-fallback", "POST", "/api/v1/staging/human", "", "", "key", 401, false},
		{"cookie-no-fallback", "POST", "/api/v1/staging/human", "", "", "cookie", 401, false},
		{"bad-bearer-no-key-fallback", "POST", "/api/v1/staging/human", "bad", "", "key", 401, false},
		{"agent-as-human", "POST", "/api/v1/staging/human", "agent", "", "", 401, false},
		{"service-as-agent", "POST", "/api/v1/staging/agent", "service", "", "", 401, false},
		{"human-as-service", "POST", "/api/v1/staging/service", "human", "", "", 401, false},
		{"tool-as-agent", "POST", "/api/v1/staging/agent", "tool", "", "", 401, false},
		{"viewer-privilege", "POST", "/api/v1/staging/human", "viewer", "", "", 403, false},
		{"disabled", "POST", "/api/v1/staging/human", "disabled", "", "", 401, false},
		{"wrong-tenant", "POST", "/api/v1/staging/human", "human", "1", "", 403, false},
		{"ambiguous-tenant", "POST", "/api/v1/staging/human", "human", "07", "", 403, false},
		{"public-liveness", "GET", "/livez", "", "", "", 204, false},
		{"public-readiness", "GET", "/readyz", "", "", "", 204, false},
		{"fake-health", "GET", "/api/v1/staging/fake-health", "human", "", "", 401, false},
		{"legacy-health-hidden", "GET", "/api/v1/health", "", "", "", 404, false},
		{"legacy-assets-hidden", "GET", "/api/v1/assets", "human", "", "", 404, false},
		{"legacy-scan-hidden", "POST", "/api/v1/actions/scan", "human", "", "key", 404, false},
		{"legacy-agent-hidden", "POST", "/api/v1/agents/register", "human", "", "key", 404, false},
		{"legacy-login-hidden", "POST", "/api/v1/auth/login", "", "", "", 404, false},
		{"unimplemented-route", "GET", "/api/v1/staging/unimplemented", "human", "", "", 404, false},
		{"method-denied", "GET", "/api/v1/staging/human", "human", "", "", 405, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.principal != "" {
				token := tokens[tc.principal]
				if token == "" {
					token = "bad.fixture.assertion"
				}
				r.Header.Set("Authorization", "Bearer "+token)
			}
			if tc.tenant != "" {
				r.Header.Set("X-Tenant-ID", tc.tenant)
			}
			if tc.legacy == "key" {
				r.Header.Set("X-API-Key", "legacy-fixture-key")
			}
			if tc.legacy == "cookie" {
				r.AddCookie(&http.Cookie{Name: "zds_session", Value: "legacy-fixture-session"})
				r.AddCookie(&http.Cookie{Name: "zds_web_session", Value: "legacy-fixture-session"})
			}
			before := calls.Load()
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			wantCalls := before
			if tc.effect {
				wantCalls++
			}
			if w.Code != tc.want || calls.Load() != wantCalls {
				t.Fatalf("status=%d want%d calls=%d want%d body=%s", w.Code, tc.want, calls.Load(), wantCalls, w.Body.String())
			}
		})
	}
	if audits.Load() <= 6 {
		t.Fatal("runtime identity audit missing")
	}
}

func TestStagingVerifierUnavailable(t *testing.T) {
	for _, name := range []string{"nil", "error", "nil-user", "inactive"} {
		t.Run(name, func(t *testing.T) {
			var verify func(context.Context, string, string) (*auth.User, error)
			if name != "nil" {
				verify = func(context.Context, string, string) (*auth.User, error) {
					switch name {
					case "error":
						return nil, errors.New("private-source-error")
					case "nil-user":
						return nil, nil
					default:
						return &auth.User{ID: 1, TenantID: 1, Role: auth.RoleAdmin, Status: auth.StatusDisabled}, nil
					}
				}
			}
			s := NewServer(testDB(t), WithStagingRoutes(verify, []StagingRoute{{Pattern: "POST /api/v1/staging/action", Kind: "human", Handler: func(http.ResponseWriter, *http.Request) { t.Error("failed verifier dispatched") }}}))
			defer s.Shutdown(context.Background())
			r := httptest.NewRequest("POST", "/api/v1/staging/action", nil)
			r.Header.Set("Authorization", "Bearer fixture")
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != 401 || strings.Contains(w.Body.String(), "private-source-error") {
				t.Fatalf("unsafe failure: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestStagingWorkflowEventCannotPersistUnscreenedText(t *testing.T) {
	db := testDB(t)
	id, err := db.InsertWorkflow(1, "staging fixture", "", "manual", "{}", "[]")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(db, WithStagingRoutes(func(_ context.Context, token, kind string) (*auth.User, error) {
		if token != "fixture" || kind != "human" {
			return nil, errors.New("invalid fixture identity")
		}
		return &auth.User{ID: 1, TenantID: 1, Role: auth.RoleAdmin, Status: auth.StatusActive}, nil
	}, []StagingRoute{{Pattern: "POST /api/v1/workflows/{id}/execute", Kind: "human"}}))
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"secret", `{"event":"password=STAGING_UNSCREENED_EVENT_SECRET"}`, false},
		{"pii", `{"event":"fixture@example.test"}`, false},
		{"duplicate", `{"event":"password=synthetic","event":"manual"}`, false},
		{"unknown", `{"event":"manual","note":"password=synthetic"}`, false},
		{"case-fold", `{"Event":"manual"}`, false},
		{"escaped", `{"event":"man\u0075al"}`, false},
		{"null", `null`, false},
		{"malformed", `{`, false},
		{"trailing", `{} {}`, false},
		{"oversize", strings.Repeat(" ", 4097), false},
		{"empty-body", "", true},
		{"empty-object", `{}`, true},
		{"manual", ` { "event": "manual" } `, true},
		{"empty-event", `{"event":""}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, err := db.ListExecutions(1)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("POST", fmt.Sprintf("/api/v1/workflows/%d/execute", id), strings.NewReader(tc.body))
			r.Header.Set("Authorization", "Bearer fixture")
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			after, err := db.ListExecutions(1)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.valid {
				if w.Code != 400 || len(after) != len(before) {
					t.Fatalf("rejected event persisted: status=%d before=%d after=%d", w.Code, len(before), len(after))
				}
				return
			}
			if w.Code != 200 || len(after) != len(before)+1 {
				t.Fatalf("manual event failed: status=%d before=%d after=%d body=%s", w.Code, len(before), len(after), w.Body.String())
			}
			for _, row := range after {
				if row.TriggerEvent != "manual" {
					t.Fatal("nonmanual text persisted")
				}
			}
		})
	}
	// Existing unrestricted servers retain their original trigger-event contract.
	legacy := NewServer(db)
	t.Cleanup(func() { _ = legacy.Shutdown(context.Background()) })
	r := httptest.NewRequest("POST", fmt.Sprintf("/api/v1/workflows/%d/execute", id), strings.NewReader(`{"event":"legacy-trigger"}`))
	w := httptest.NewRecorder()
	legacy.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("legacy event changed: %d", w.Code)
	}
	rows, err := db.ListExecutions(1)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range rows {
		if row.TriggerEvent == "legacy-trigger" {
			found = true
		}
	}
	if !found {
		t.Fatal("legacy trigger event lost")
	}
}

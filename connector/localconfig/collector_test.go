package localconfig_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/connector/localconfig"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/assessment"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/operator"
	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/vault"
)

type collectorFixture struct {
	mu       sync.Mutex
	db       *store.DB
	backend  *execution.LoopbackHTTPBackend
	asset    int64
	raw      []byte
	requests int
}

func newCollectorFixture(t *testing.T) *collectorFixture {
	t.Helper()
	f := &collectorFixture{raw: []byte(`{"secure":true}`)}
	var err error
	f.db, err = store.Open(filepath.Join(t.TempDir(), "collector.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Close() })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests++
		if r.Method != http.MethodGet || r.URL.Path != "/config" {
			t.Error("collector exceeded read-only endpoint scope")
			w.WriteHeader(405)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(f.raw)
	}))
	t.Cleanup(server.Close)
	f.backend, err = execution.NewLoopbackHTTPBackend(server.URL+"/config", operator.LocalAuditRecorder{DB: f.db})
	if err != nil {
		t.Fatal(err)
	}
	f.asset, err = f.db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: "127.0.0.1", Hostname: "local-collector-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func (f *collectorFixture) set(raw string) { f.mu.Lock(); defer f.mu.Unlock(); f.raw = []byte(raw) }
func (f *collectorFixture) collector(t *testing.T) *localconfig.Collector {
	t.Helper()
	c, err := localconfig.New(f.db, f.backend, 1, f.asset, "local-collector-test", true)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func collect(t *testing.T, c *localconfig.Collector) *localconfig.Observation {
	t.Helper()
	o, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return o
}
func laterThan(t *testing.T, seconds int64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Unix() <= seconds {
		if time.Now().After(deadline) {
			t.Fatal("real observation clock failed to advance")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLocalCollectorAssessmentDriftAndStableIdentity(t *testing.T) {
	f := newCollectorFixture(t)
	c := f.collector(t)
	baseline := collect(t, c)
	if len(baseline.Snapshot.Findings) != 0 || len(baseline.Snapshot.Assets) != 1 {
		t.Fatal("invalid secure baseline")
	}
	sum := sha256.Sum256(baseline.Data)
	if baseline.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("observation digest mismatch")
	}
	f.set(`{"secure":false}`)
	laterThan(t, baseline.Snapshot.ObservedAt)
	changed := collect(t, c)
	if len(changed.Snapshot.Findings) != 1 {
		t.Fatal("insecure observation omitted finding")
	}
	found := changed.Snapshot.Findings[0]
	if found.State != model.StateOpen || found.Service != f.backend.Endpoint() {
		t.Fatal("wrong finding state/endpoint binding")
	}
	drift, err := assessment.Compare(baseline.Snapshot, changed.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	added := false
	for _, v := range drift.Changes {
		if v.Kind == "finding" && v.Status == "added" {
			added = true
		}
	}
	if !added {
		t.Fatal("missing changed-state drift")
	}
	again := collect(t, c)
	if len(again.Snapshot.Findings) != 1 || again.Snapshot.Findings[0].ID != found.ID || again.Snapshot.Findings[0].FingerprintHash != found.FingerprintHash {
		t.Fatal("repeat collection duplicated identity")
	}
	f.set(`{"secure":true}`)
	laterThan(t, changed.Snapshot.ObservedAt)
	clean := collect(t, c)
	if len(clean.Snapshot.Findings) != 0 {
		t.Fatal("secure observation retained insecure result")
	}
	stored, err := f.db.GetFinding(found.ID, 1)
	if err != nil || stored == nil || stored.State != model.StateOpen {
		t.Fatal("collector independently closed finding", err)
	}
	drift, err = assessment.Compare(changed.Snapshot, clean.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	gone := false
	for _, v := range drift.Changes {
		if v.Kind == "finding" && v.Status == "no_longer_observed" {
			gone = true
		}
	}
	if !gone {
		t.Fatal("missing bounded absence classification")
	}
}

func TestLocalCollectorEndpointIdentityAndRecurrence(t *testing.T) {
	f := newCollectorFixture(t)
	f.set(`{"secure":false}`)
	c := f.collector(t)
	first := collect(t, c)
	id := first.Snapshot.Findings[0].ID
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"secure":false}`)) }))
	defer other.Close()
	b, err := execution.NewLoopbackHTTPBackend(other.URL+"/config", operator.LocalAuditRecorder{DB: f.db})
	if err != nil {
		t.Fatal(err)
	}
	second, err := localconfig.New(f.db, b, 1, f.asset, "second-endpoint", true)
	if err != nil {
		t.Fatal(err)
	}
	alternate := collect(t, second)
	if alternate.Snapshot.Findings[0].ID == id || alternate.Snapshot.Findings[0].FingerprintHash == first.Snapshot.Findings[0].FingerprintHash {
		t.Fatal("distinct authorized endpoints collapsed finding identity")
	}
	if err = f.db.UpdateFindingState(id, model.StateRemediated); err != nil {
		t.Fatal(err)
	}
	recurrence := collect(t, c)
	found := recurrence.Snapshot.Findings[0]
	if found.ID != id || found.State != model.StateOpen {
		t.Fatal("recurrent insecure state incorrectly remains closed")
	}
}

func TestLocalCollectorAuthorizationAndInvalidResponse(t *testing.T) {
	f := newCollectorFixture(t)
	for _, tc := range []struct {
		name          string
		tenant, asset int64
		consent       bool
	}{
		{"no-consent", 1, f.asset, false}, {"other-tenant", 2, f.asset, true}, {"missing-asset", 1, f.asset + 100, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := localconfig.New(f.db, f.backend, tc.tenant, tc.asset, "scope-check", tc.consent); err == nil {
				t.Fatal("unauthorized collector constructed")
			}
		})
	}
	f.mu.Lock()
	requests := f.requests
	f.mu.Unlock()
	if requests != 0 {
		t.Fatal("authorization rejection contacted endpoint")
	}
	c := f.collector(t)
	for _, raw := range []string{`{}`, `{"secure":false,"secure":true}`, `{"secure":false,"extra":"untrusted"}`, `{"secure":false,"note":"-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----"}`} {
		f.set(raw)
		if _, err := c.Collect(context.Background()); err == nil {
			t.Fatal("invalid or secret-bearing response accepted")
		}
	}
	f.set(`{"secure":false}`)
	o := collect(t, c)
	if !bytes.Equal(o.Data, []byte(`{"secure":false}`)) {
		t.Fatal("unexpected observation bytes")
	}
}

func TestAuthenticatedCollectorProvenanceAndCredentialRevocation(t *testing.T) {
	f := newCollectorFixture(t)
	var requests atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer collector-synthetic-token" {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"secure":false}`))
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	var revoked atomic.Bool
	cfg := execution.AuthenticatedLoopbackConfig{Endpoint: server.URL + "/config", Roots: roots, TenantID: 1, Environment: "staging-local", CredentialRef: "test-collector"}
	cfg.ResolveCredential = func(context.Context, string) (execution.ConnectorCredential, error) {
		return execution.ConnectorCredential{Reference: cfg.CredentialRef, Endpoint: cfg.Endpoint, TenantID: 1, Environment: cfg.Environment, Revoked: revoked.Load(), Credential: vault.Credential{Password: "collector-synthetic-token", ExpiresAt: time.Now().Add(time.Hour)}}, nil
	}
	cfg.Authorize = func(_ context.Context, tenant int64, env, task, method string) error {
		if tenant != 1 || env != "staging-local" || task != "authenticated-collector" || method != http.MethodGet {
			return execution.ErrDenied
		}
		return nil
	}
	b, err := execution.NewAuthenticatedLoopbackHTTPBackend(cfg, operator.LocalAuditRecorder{DB: f.db}, func(_ context.Context, _ int64, _ string, raw []byte) ([]byte, error) { return raw, nil })
	if err != nil {
		t.Fatal(err)
	}
	c, err := localconfig.New(f.db, b, 1, f.asset, "authenticated-collector", true)
	if err != nil {
		t.Fatal(err)
	}
	observation := collect(t, c)
	if len(observation.Snapshot.Findings) != 1 || !strings.Contains(observation.Snapshot.Provenance, "authenticated HTTPS GET; environment:staging-local;") || strings.Contains(observation.Snapshot.Provenance, "collector-synthetic-token") {
		t.Fatalf("invalid provenance: %s", observation.Snapshot.Provenance)
	}
	revoked.Store(true)
	if _, err = c.Collect(context.Background()); !errors.Is(err, execution.ErrConnectorCredential) {
		t.Fatalf("revoked collection: %v", err)
	}
	if requests.Load() != 1 {
		t.Fatal("revoked credential contacted endpoint")
	}
}

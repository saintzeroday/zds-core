package operator_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/connector/localconfig"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
	"github.com/saintzeroday/zds-core/pkg/operator"
	"github.com/saintzeroday/zds-core/store"
)

type remediationFixture struct {
	mu              sync.Mutex
	db              *store.DB
	anchor          chain.Anchor
	backend         *execution.LoopbackHTTPBackend
	server          *httptest.Server
	config          operator.LocalRemediationConfig
	state           []byte
	puts, afterGets int
	mode            string
	afterPut        func()
	dbpath          string
}

func newRemediationFixture(t *testing.T) *remediationFixture {
	t.Helper()
	root := t.TempDir()
	f := &remediationFixture{state: []byte(`{"secure":false}`), dbpath: filepath.Join(root, "fixture.sqlite")}
	var err error
	f.db, err = store.Open(f.dbpath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Close() })
	f.anchor, err = chain.Open(filepath.Join(root, "ledger"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.anchor.(interface{ Close() error }).Close() })
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.URL.Path != "/config" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPut {
			f.puts++
			f.afterGets = 0
			if f.mode == "action-fails" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			raw, e := io.ReadAll(io.LimitReader(r.Body, 4097))
			if e != nil {
				w.WriteHeader(400)
				return
			}
			f.state = raw
			if f.afterPut != nil {
				f.afterPut()
			}
		} else if r.Method == http.MethodGet && f.puts > 0 {
			f.afterGets++
		}
		raw := f.state
		if (f.mode == "validation-fails" && f.afterGets >= 1) || (f.mode == "independent-fails" && f.afterGets >= 2) {
			raw = []byte(`{"secure":false}`)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	t.Cleanup(f.server.Close)
	f.backend, err = execution.NewLoopbackHTTPBackend(f.server.URL+"/config", operator.LocalAuditRecorder{DB: f.db})
	if err != nil {
		t.Fatal(err)
	}
	asset, err := f.db.InsertAsset(&model.Asset{TenantID: 1, IPAddress: "127.0.0.1", Context: "internal", Hostname: "disposable-local-config"})
	if err != nil {
		t.Fatal(err)
	}
	collector, err := localconfig.New(f.db, f.backend, 1, asset, "remediation-collection", true)
	if err != nil {
		t.Fatal(err)
	}
	observation, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(observation.Snapshot.Findings) != 1 {
		t.Fatal("fixture finding absent")
	}
	evidence := filepath.Join(root, "evidence")
	if err = os.Mkdir(evidence, 0700); err != nil {
		t.Fatal(err)
	}
	f.config = operator.LocalRemediationConfig{TenantID: 1, FindingID: observation.Snapshot.Findings[0].ID, TaskID: "bounded-remediation", EvidenceDir: evidence, NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Allow: true, Classification: modelrouter.ClassificationPublic}
	return f
}
func (f *remediationFixture) host(t *testing.T) *operator.LocalRemediationHost {
	t.Helper()
	h, err := operator.NewLocalRemediationHost(f.db, f.config, f.backend, f.anchor)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
func (f *remediationFixture) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.puts }
func (f *remediationFixture) finding(t *testing.T) *model.Finding {
	t.Helper()
	v, err := f.db.GetFinding(f.config.FindingID, 1)
	if err != nil || v == nil {
		t.Fatal("finding unavailable", err)
	}
	return v
}
func (f *remediationFixture) audit(t *testing.T, action string) string {
	t.Helper()
	db, err := sql.Open("sqlite", f.dbpath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT detail,metadata FROM audit_events WHERE action=?`, action)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out string
	for rows.Next() {
		var detail, metadata string
		if err = rows.Scan(&detail, &metadata); err != nil {
			t.Fatal(err)
		}
		out += detail + metadata
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLocalRemediationVerifiedProofAndReplay(t *testing.T) {
	f := newRemediationFixture(t)
	h := f.host(t)
	second := f.host(t)
	ctx := context.Background()
	if err := h.Propose(ctx); err != nil {
		t.Fatal(err)
	}
	if f.count() != 0 {
		t.Fatal("proposal executed effect")
	}
	bundle, err := h.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := f.finding(t)
	if found.State != model.StateRemediated {
		t.Fatalf("missing verified transition: %+v", found)
	}
	if f.count() != 1 {
		t.Fatal("effect count", f.count())
	}
	rawDB, err := sql.Open("sqlite", f.dbpath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	var stamped int
	if err = rawDB.QueryRow(`SELECT count(*) FROM findings WHERE id=? AND remediated_at IS NOT NULL`, f.config.FindingID).Scan(&stamped); err != nil || stamped != 1 {
		t.Fatal("missing persisted remediation timestamp", err)
	}
	if err = operator.VerifyLocalRemediationBundle(bundle, bundle.Expectations); err != nil {
		t.Fatal(err)
	}
	if f.audit(t, "local.remediation.verified") == "" {
		t.Fatal("missing verified audit")
	}
	if _, err = h.Run(ctx); err == nil {
		t.Fatal("same handle replay accepted")
	}
	if err = second.Propose(ctx); err == nil {
		if _, err = second.Run(ctx); err == nil {
			t.Fatal("new handle replay accepted")
		}
	}
	if f.count() != 1 {
		t.Fatal("replay dispatched an effect")
	}
	entries, err := os.ReadDir(f.config.EvidenceDir)
	if err != nil || len(entries) != 1 {
		t.Fatal("missing retained bundle", err)
	}
	info, err := entries[0].Info()
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("bundle permissions", err)
	}
	encoded, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"finding-content", "finding-time", "action", "result-evidence", "measurement", "proposal", "signature", "tenant-pin", "record-pin", "key-pin"} {
		t.Run(kind, func(t *testing.T) {
			var b operator.LocalRemediationBundle
			if err := json.Unmarshal(encoded, &b); err != nil {
				t.Fatal(err)
			}
			expect := b.Expectations
			switch kind {
			case "finding-content":
				b.Finding.Title = "different finding"
			case "finding-time":
				b.Finding.UpdatedAt = b.Finding.UpdatedAt.Add(time.Second)
			case "action":
				b.Action[0] ^= 1
			case "result-evidence":
				b.Evidence[0].Data[0] ^= 1
			case "measurement":
				b.Measurement.Data[0] ^= 1
			case "proposal":
				b.Proposal[0] ^= 1
			case "signature":
				b.Receipt.Anchor.Block.Signature[0] ^= 1
			case "tenant-pin":
				expect.Finding.TenantID++
			case "record-pin":
				expect.RecordID += "-other"
			case "key-pin":
				expect.SigningKey[0] ^= 1
			}
			if err := operator.VerifyLocalRemediationBundle(&b, expect); err == nil {
				t.Fatal("tampered lineage accepted")
			}
		})
	}
}

func TestLocalRemediationDenialAndApproval(t *testing.T) {
	for _, kind := range []string{"deny", "approval"} {
		t.Run(kind, func(t *testing.T) {
			f := newRemediationFixture(t)
			f.config.Allow = kind != "deny"
			f.config.RequireApproval = kind == "approval"
			h := f.host(t)
			ctx := context.Background()
			err := h.Propose(ctx)
			if kind == "deny" {
				if !errors.Is(err, execution.ErrDenied) {
					t.Fatal("missing denial", err)
				}
				if _, err = h.Run(ctx); err == nil {
					t.Fatal("denied run allowed")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if _, err = h.Run(ctx); !errors.Is(err, execution.ErrApprovalRequired) {
					t.Fatal("missing approval pause", err)
				}
				if f.count() != 0 || f.finding(t).State != model.StateOpen {
					t.Fatal("approval pause changed target/finding")
				}
				if err = h.Approve(ctx, "local-remediator"); err == nil {
					t.Fatal("worker self-approved")
				}
				if err = h.Approve(ctx, "local-reviewer"); err != nil {
					t.Fatal(err)
				}
				if _, err = h.Run(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "deny" && (f.count() != 0 || f.finding(t).State != model.StateOpen) {
				t.Fatal("denial mutated finding/target")
			}
		})
	}
}

func TestLocalRemediationFailureKeepsFindingOpen(t *testing.T) {
	for _, mode := range []string{"action-fails", "validation-fails", "independent-fails", "finding-cas"} {
		t.Run(mode, func(t *testing.T) {
			f := newRemediationFixture(t)
			f.mode = mode
			h := f.host(t)
			ctx := context.Background()
			if mode == "finding-cas" {
				f.afterPut = func() {
					v, err := f.db.GetFinding(f.config.FindingID, 1)
					if err != nil || v == nil {
						t.Error("finding unavailable during concurrent update", err)
						return
					}
					v.Evidence = "newly observed independent update"
					if _, _, err := f.db.UpsertFinding(v); err != nil {
						t.Error(err)
					}
				}
			}
			if err := h.Propose(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := h.Run(ctx); err == nil {
				t.Fatal("failed lifecycle accepted")
			}
			if f.finding(t).State != model.StateOpen || f.count() != 1 {
				t.Fatal("failed action/verification changed state or repeated effect")
			}
			if _, err := h.Run(ctx); err == nil {
				t.Fatal("failed claimed action replayed")
			}
			if f.count() != 1 {
				t.Fatal("replay sent second request")
			}
			if mode == "independent-fails" && f.audit(t, "local.remediation.verification_failed") == "" {
				t.Fatal("verification failure invisible")
			}
		})
	}
}

func TestLocalRemediationPinnedEndpointAndTenant(t *testing.T) {
	f := newRemediationFixture(t)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("wrong endpoint contacted")
		_, _ = w.Write([]byte(`{"secure":true}`))
	}))
	defer other.Close()
	backend, err := execution.NewLoopbackHTTPBackend(other.URL+"/config", operator.LocalAuditRecorder{DB: f.db})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = operator.NewLocalRemediationHost(f.db, f.config, backend, f.anchor); err == nil {
		t.Fatal("finding from other endpoint accepted")
	}
	c := f.config
	c.TenantID = 2
	if _, err = operator.NewLocalRemediationHost(f.db, c, f.backend, f.anchor); err == nil {
		t.Fatal("cross-tenant finding accepted")
	}
	if f.count() != 0 {
		t.Fatal("constructor executed effect")
	}
}

func TestLocalRemediationEgressBeforePersistence(t *testing.T) {
	for _, tc := range []struct {
		name  string
		class modelrouter.Classification
		note  string
		deny  bool
	}{
		{"redact", modelrouter.ClassificationCustomer, "private person address", false},
		{"secret", modelrouter.ClassificationPublic, "-----BEGIN PRIVATE KEY-----\nfixture-secret\n-----END PRIVATE KEY-----", true},
		{"unknown", "BIOMETRIC", "private biometric fixture", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRemediationFixture(t)
			f.config.Classification = tc.class
			f.config.Note = tc.note
			h, err := operator.NewLocalRemediationHost(f.db, f.config, f.backend, f.anchor)
			if tc.deny {
				if err == nil {
					t.Fatal("egress denial missing")
				}
				if f.count() != 0 {
					t.Fatal("denied payload left boundary")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if err = h.Propose(context.Background()); err != nil {
					t.Fatal(err)
				}
				b, err := h.Run(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				raw, err := json.Marshal(b)
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(raw, []byte(tc.note)) {
					t.Fatal("plaintext sensitive note retained in bundle")
				}
				f.mu.Lock()
				wire := bytes.Clone(f.state)
				f.mu.Unlock()
				if !bytes.Contains(wire, []byte("[redacted]")) || bytes.Contains(wire, []byte(tc.note)) {
					t.Fatal("wire payload not redacted")
				}
			}
			audit := f.audit(t, "local.egress.proposal")
			if audit == "" || bytes.Contains([]byte(audit), []byte(tc.note)) {
				t.Fatal("missing policy audit or leaked original note")
			}
		})
	}
}

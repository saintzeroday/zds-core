package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/saintzeroday/zds-core/api"
	"github.com/saintzeroday/zds-core/auth"
	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/connector"
	"github.com/saintzeroday/zds-core/connector/localconfig"
	_ "github.com/saintzeroday/zds-core/connector/staging"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/assessment"
	"github.com/saintzeroday/zds-core/pkg/egress"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
	"github.com/saintzeroday/zds-core/pkg/operator"
	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/workflow"
)

type stagingObservation struct {
	Snapshot assessment.Snapshot  `json:"snapshot"`
	Previous *assessment.Snapshot `json:"previous,omitempty"`
	Data     []byte               `json:"data"`
	DataSHA  string               `json:"data_sha256"`
	Receipt  *chain.PortableProof `json:"receipt"`
}
type stagingRuntime struct {
	degraded  atomic.Bool
	mu        sync.Mutex
	root      string
	cfg       stagingConfig
	db        *store.DB
	anchor    chain.Anchor
	identity  stagingIdentityVerifier
	gate      *egress.RuntimeGate
	backend   *execution.LoopbackHTTPBackend
	collector *localconfig.Collector
	host      *operator.LocalRemediationHost
	server    *api.Server
	started   time.Time
}

func (s *stagingRuntime) audit(ctx context.Context, kind string, v any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	success := true
	switch d := v.(type) {
	case auth.StagingIdentityEvent:
		success = d.Decision == "ALLOW"
	case egress.RuntimeDecision:
		success = d.Action != "deny"
	case execution.Decision:
		success = d.Outcome == execution.Allow
	}
	if kind == "staging.failure" {
		success = false
	}
	_, e = s.db.InsertAuditEvent(1, kind, "staging-runtime", "", "", "synthetic_authority", "staging-local", "bounded staging decision", success, string(b))
	if e != nil {
		s.degraded.Store(true)
	}
	return e
}

type stagingIdentityVerifier interface {
	Verify(context.Context, string, auth.PrincipalKind) (*auth.StagingIdentity, error)
}

func (s *stagingRuntime) makeIdentity() error {
	if s.cfg.Hardening != nil {
		return s.makeExternalIdentity()
	}
	key, e := stagingPrivate(filepath.Join(s.root, "issuer.key"), 64)
	if e != nil {
		return e
	}
	v, e := auth.NewStagingVerifier(auth.StagingVerifierConfig{Secret: key, TenantID: 1, Environment: s.cfg.Environment, Issuer: "zds-staging-fixture", Audience: "zds-staging-runtime", MaxTTL: 15 * time.Minute, Principals: stagingUsers,
		ResolveUser: func(ctx context.Context, id int64) (*auth.User, error) {
			st, e := loadStagingState(s.root)
			p, ok := stagingUsers[id]
			if e != nil || !ok {
				return nil, stagingDenied()
			}
			status := auth.StatusActive
			if st.DisabledPrincipals[strconv.FormatInt(id, 10)] {
				status = auth.StatusDisabled
			}
			return &auth.User{ID: id, TenantID: 1, Role: p.Role, Status: status}, nil
		},
		IsRevoked: func(ctx context.Context, id string) (bool, error) {
			st, e := loadStagingState(s.root)
			return st.Revoked[id], e
		},
		Audit: func(ctx context.Context, event auth.StagingIdentityEvent) error {
			return s.audit(ctx, "staging.identity", event)
		}})
	if e != nil {
		return e
	}
	s.identity = v
	return nil
}
func (s *stagingRuntime) internalIdentity(ctx context.Context, id int64, kind auth.PrincipalKind) error {
	raw, e := stagingPrivate(filepath.Join(s.root, fmt.Sprintf("principal-%d.jwt", id)), 8192)
	if e != nil {
		return stagingDenied()
	}
	_, e = s.identity.Verify(ctx, string(raw), kind)
	return e
}
func (s *stagingRuntime) authorize(ctx context.Context, destination string) error {
	st, e := loadStagingState(s.root)
	if s.degraded.Load() || e != nil || !st.Enabled || st.DisabledConnectors[destination] || st.Failures[destination] >= 3 {
		return stagingDenied()
	}
	n, e := stagingUsage(s.root)
	if e != nil || n >= s.cfg.MaxDataBytes {
		return stagingDenied()
	}
	if e = s.internalIdentity(ctx, 2, auth.PrincipalService); e != nil {
		return e
	}
	image := sha256.Sum256([]byte("staging-import-v1"))
	p := execution.Policy{Version: "staging-import-v1", TenantID: 1, TaskID: "staging-connectors", Backend: "local-import", Images: []string{"sha256:" + hex.EncodeToString(image[:])}, Max: execution.DefaultLimits(), Validation: []execution.Validation{{Name: "parse", Command: execution.Command{Argv: []string{"parse"}}}}, ImportNames: []string{"staging-nmap", "staging-network-assurance"}}
	action := execution.ActionRequest{TenantID: 1, TaskID: p.TaskID, Kind: "connector.import", Target: destination}
	if destination == "local-config" {
		p.Backend = execution.LoopbackHTTPBackendName
		p.LoopbackURL = s.targetEndpoint()
		p.ImportNames = nil
		action.Kind = "validate"
		action.Target = p.LoopbackURL
		action.Command = execution.Command{Argv: []string{"http-readback-config"}}
	}
	guardian, e := execution.NewGuardian(p)
	if e != nil {
		return e
	}
	decision := guardian.Decide(action)
	if e = s.audit(ctx, "staging.authority", decision); e != nil {
		return e
	}
	if decision.Outcome != execution.Allow {
		return stagingDenied()
	}
	return nil
}
func newStagingRuntime(root string, c stagingConfig) (*stagingRuntime, error) {
	if _, e := stagingUsage(root); e != nil {
		return nil, e
	}
	db, e := store.Open(filepath.Join(root, "core.sqlite"))
	if e != nil {
		return nil, e
	}
	s := &stagingRuntime{root: root, cfg: c, db: db, started: stagingNow()}
	ok := false
	defer func() {
		if !ok {
			s.close()
		}
	}()
	s.anchor, e = chain.Open(filepath.Join(root, "ledger"))
	if e != nil {
		return nil, e
	}
	if e = s.recoveryConsistent(); e != nil {
		return nil, e
	}
	if e = s.makeIdentity(); e != nil {
		return nil, e
	}
	s.gate, e = egress.NewRuntimeGate(egress.RuntimePolicy{TenantID: 1, Environment: c.Environment, Destinations: []string{"local-config", "staging-nmap", "staging-network-assurance"}, Audit: func(ctx context.Context, d egress.RuntimeDecision) error { return s.audit(ctx, "staging.privacy", d) }, Authorize: s.authorize})
	if e != nil {
		return nil, e
	}
	guard := func(ctx context.Context, tenant int64, method string, raw []byte) ([]byte, error) {
		approved, e := s.gate.Prepare(ctx, tenant, c.Environment, "local-config", modelrouter.ClassificationPublic, raw)
		if e != nil {
			return nil, e
		}
		if e = s.internalIdentity(ctx, 4, auth.PrincipalTool); e != nil {
			return nil, e
		}
		return approved, nil
	}
	if c.Hardening == nil {
		s.backend, e = execution.NewGuardedLoopbackHTTPBackend(s.targetEndpoint(), operator.LocalAuditRecorder{DB: db}, guard)
	} else {
		roots, err := s.trustRoots()
		if err != nil {
			return nil, err
		}
		s.backend, e = execution.NewAuthenticatedLoopbackHTTPBackend(execution.AuthenticatedLoopbackConfig{Endpoint: s.targetEndpoint(), Roots: roots, TenantID: 1, Environment: c.Environment, CredentialRef: c.Hardening.CredentialRef, ResolveCredential: s.resolveConnectorCredential, Authorize: func(ctx context.Context, tenant int64, environment, task, method string) error {
			if tenant != 1 || environment != c.Environment || task == "" || (method != "GET" && method != "PUT") {
				return stagingDenied()
			}
			return s.authorize(ctx, "local-config")
		}}, operator.LocalAuditRecorder{DB: db}, guard)
	}
	if e != nil {
		return nil, e
	}
	asset, e := db.GetAssetByIP("internal", "127.0.0.1", 1)
	if e != nil {
		return nil, e
	}
	if asset == nil {
		id, e := db.InsertAsset(&model.Asset{TenantID: 1, IPAddress: "127.0.0.1", Context: "internal", Hostname: "staging-local-fixture", AssetType: "server", FirstSeen: stagingNow(), LastSeen: stagingNow()})
		if e != nil {
			return nil, e
		}
		asset = &model.Asset{ID: id}
	}
	s.collector, e = localconfig.New(db, s.backend, 1, asset.ID, "staging-collector", true)
	if e != nil {
		return nil, e
	}
	st, e := loadStagingState(root)
	if e != nil {
		return nil, e
	}
	if st.Proposal != nil {
		f, e := db.GetFinding(st.Proposal.FindingID, 1)
		if e != nil {
			return nil, e
		}
		if f != nil && f.State != model.StateRemediated {
			s.host, e = operator.NewLocalRemediationHost(db, *st.Proposal, s.backend, s.anchor)
			if e != nil {
				return nil, e
			}
			if e = s.host.Propose(context.Background()); e != nil {
				return nil, e
			}
			if e = s.host.RestoreWorkflow(st.WorkflowID); e != nil {
				return nil, e
			}
		}
	}
	s.server = api.NewServer(db, api.WithStagingRoutes(func(ctx context.Context, token, kind string) (*auth.User, error) {
		v, e := s.identity.Verify(ctx, token, auth.PrincipalKind(kind))
		if e != nil {
			return nil, e
		}
		return v.User, nil
	}, []api.StagingRoute{
		{Pattern: "GET /livez", Kind: "health", Handler: s.live}, {Pattern: "GET /readyz", Kind: "health", Handler: s.ready},
		{Pattern: "POST /api/v1/staging/collect", Kind: "service", Handler: s.collect},
		{Pattern: "POST /api/v1/staging/import/{connector}", Kind: "service", Handler: s.importData},
		{Pattern: "POST /api/v1/staging/propose", Kind: "agent", Handler: s.propose},
		{Pattern: "POST /api/v1/staging/approve", Kind: "human", Handler: s.approve},
		{Pattern: "POST /api/v1/staging/control", Kind: "human", Handler: s.control},
		{Pattern: "GET /api/v1/staging/status", Kind: "human", Handler: s.status},
		{Pattern: "POST /api/v1/workflows/{id}/execute", Kind: "human"},
		{Pattern: "GET /api/v1/assets", Kind: "human"}, {Pattern: "GET /api/v1/findings", Kind: "human"},
	}), api.WithLocalRemediationResolver(func(tenant, id int64) workflow.ActionExecutor {
		st, e := loadStagingState(root)
		if e == nil && tenant == 1 && id == st.WorkflowID {
			return s
		}
		return nil
	}))
	ok = true
	return s, nil
}
func (s *stagingRuntime) close() {
	if s.server != nil {
		_ = s.server.Shutdown(context.Background())
	}
	if c, ok := s.anchor.(interface{ Close() error }); ok {
		_ = c.Close()
	}
	if s.db != nil {
		_ = s.db.Close()
	}
}
func stageJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func stageError(w http.ResponseWriter, status int) {
	stageJSON(w, status, map[string]string{"error": "staging operation denied"})
}
func (s *stagingRuntime) live(w http.ResponseWriter, r *http.Request) {
	stageJSON(w, 200, map[string]any{"live": true, "uptime_seconds": int64(time.Since(s.started).Seconds()), "version": "staging-v1"})
}
func (s *stagingRuntime) ready(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recoveryConsistent() != nil {
		s.degraded.Store(true)
	}
	st, e := loadStagingState(s.root)
	n, ne := stagingUsage(s.root)
	schema, se := s.db.SchemaVersion()
	ready := e == nil && ne == nil && se == nil && st.Enabled && n < s.cfg.MaxDataBytes && !s.degraded.Load()
	for _, name := range []string{"local-config", "staging-nmap", "staging-network-assurance"} {
		if st.DisabledConnectors[name] || st.Failures[name] >= 3 {
			ready = false
		}
	}
	if ready {
		for _, id := range []int64{2, 3, 4} {
			if s.internalIdentity(r.Context(), id, stagingUsers[id].Kind) != nil {
				ready = false
			}
		}
	}
	code := 200
	if !ready {
		code = 503
	}
	stageJSON(w, code, map[string]any{"ready": ready, "schema": schema, "data_bytes": n, "limit_bytes": s.cfg.MaxDataBytes})
}
func (s *stagingRuntime) status(w http.ResponseWriter, r *http.Request) {
	st, e := loadStagingState(s.root)
	if e != nil {
		stageError(w, 503)
		return
	}
	stageJSON(w, 200, st)
}
func (s *stagingRuntime) failure(ctx context.Context, name string) {
	st, e := loadStagingState(s.root)
	if e != nil {
		s.degraded.Store(true)
		return
	}
	st.Failures[name]++
	if s.audit(ctx, "staging.failure", map[string]any{"connector": name, "category": "operation_failed", "failures": st.Failures[name]}) != nil {
		s.degraded.Store(true)
	}
	if stagingWrite(filepath.Join(s.root, "state.json"), st) != nil {
		s.degraded.Store(true)
	}
}
func (s *stagingRuntime) saveObservation(ctx context.Context, snapshot assessment.Snapshot, data []byte) (nameOut string, errOut error) {
	defer func() {
		if errOut != nil {
			s.degraded.Store(true)
		}
	}()
	if s.cfg.Hardening != nil {
		if e := s.beginCustodyWrite(); e != nil {
			return "", e
		}
	}
	st, e := loadStagingState(s.root)
	if e != nil {
		return "", e
	}
	var previous *assessment.Snapshot
	if path := st.Last[snapshot.Source]; path != "" {
		if !stagingSafeName(path) {
			return "", stagingDenied()
		}
		var old stagingObservation
		raw, e := stagingPrivate(filepath.Join(s.root, "evidence", path+".json"), 4<<20)
		if e != nil || stagingStrict(raw, &old) != nil {
			return "", stagingDenied()
		}
		previous = &old.Snapshot
	}
	var raw []byte
	var expect assessment.Expectations
	id, e := assessment.SnapshotID(snapshot)
	if e != nil {
		return "", e
	}
	expect = assessment.Expectations{TenantID: 1, Source: snapshot.Source, BaselineID: id, SnapshotID: id}
	if previous == nil {
		raw, e = assessment.ObservationBytes(snapshot, nil)
	} else {
		raw, e = assessment.ObservationBytes(*previous, &snapshot)
		expect.BaselineID, _ = assessment.SnapshotID(*previous)
	}
	if e != nil {
		return "", e
	}
	receipt, e := assessment.AnchorObservation(raw, expect, s.anchor)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(data)
	observation := stagingObservation{snapshot, previous, data, hex.EncodeToString(sum[:]), receipt}
	name := "obs-" + id
	path := filepath.Join(s.root, "evidence", name+".json")
	encoded, _ := json.Marshal(observation)
	if old, e := os.ReadFile(path); e == nil {
		if !bytes.Equal(old, encoded) {
			return "", stagingDenied()
		}
	} else {
		f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return "", e
		}
		_, e = f.Write(encoded)
		if e == nil {
			e = f.Sync()
		}
		ce := f.Close()
		if e != nil {
			return "", e
		}
		if ce != nil {
			return "", ce
		}
	}
	if e = s.trustArtifact(name+".json", encoded, receipt.Block.SignerPubKey[:], nil); e != nil {
		return "", e
	}
	if e = s.audit(ctx, "staging.observation", map[string]string{"id": id, "source": snapshot.Source, "data_sha256": observation.DataSHA}); e != nil {
		return "", e
	}
	st.Last[snapshot.Source] = name
	key := snapshot.Source
	if key == localconfig.Source {
		key = "local-config"
	}
	st.Failures[key] = 0
	if e = stagingWrite(filepath.Join(s.root, "state.json"), st); e != nil {
		return "", e
	}
	if s.cfg.Hardening != nil {
		if e = s.finishCustodyWrite(); e != nil {
			return "", e
		}
	}
	return name, nil
}
func (s *stagingRuntime) collect(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	st, e := loadStagingState(s.root)
	if e == nil {
		if n := st.Last[localconfig.Source]; n != "" {
			var old stagingObservation
			b, e := stagingPrivate(filepath.Join(s.root, "evidence", n+".json"), 4<<20)
			if e == nil && json.Unmarshal(b, &old) == nil {
				_ = waitLocalObservation(ctx, old.Snapshot.ObservedAt)
			}
		}
	}
	o, e := s.collector.Collect(ctx)
	if e != nil {
		s.failure(ctx, "local-config")
		stageError(w, 403)
		return
	}
	name, e := s.saveObservation(ctx, o.Snapshot, o.Data)
	if e != nil {
		s.degraded.Store(true)
		stageError(w, 500)
		return
	}
	stageJSON(w, 200, map[string]any{"artifact": name, "findings": len(o.Snapshot.Findings)})
}
func (s *stagingRuntime) importData(w http.ResponseWriter, r *http.Request) {
	// The historical staging import retains raw source bytes. Hardened custody
	// forbids raw-import backup until a separate governed retention path exists.
	if s.cfg.Hardening != nil {
		stageError(w, 403)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	name := r.PathValue("connector")
	ip, ok := s.cfg.Imports[name]
	if !ok {
		stageError(w, 403)
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if e != nil {
		stageError(w, 400)
		return
	}
	raw, e = s.gate.Prepare(ctx, 1, s.cfg.Environment, name, modelrouter.ClassificationPublic, raw)
	if e != nil {
		s.failure(ctx, name)
		stageError(w, 403)
		return
	}
	c, e := connector.Get(name, map[string]string{"host_ip": ip})
	if e != nil {
		stageError(w, 503)
		return
	}
	format := "json"
	if name == "staging-nmap" {
		format = "xml"
	}
	findings, e := c.ImportFile(raw, format)
	if e != nil {
		s.failure(ctx, name)
		stageError(w, 400)
		return
	}
	normalized, _ := json.Marshal(findings)
	screened, se := s.gate.Prepare(ctx, 1, s.cfg.Environment, name, modelrouter.ClassificationPublic, normalized)
	if se != nil || !bytes.Equal(screened, normalized) {
		s.failure(ctx, name)
		stageError(w, 403)
		return
	}
	asset, e := s.db.GetAssetByIP("staging-import", ip, 1)
	if e != nil {
		s.degraded.Store(true)
		stageError(w, 500)
		return
	}
	if asset == nil {
		id, e := s.db.InsertAsset(&model.Asset{TenantID: 1, IPAddress: ip, Context: "staging-import", AssetType: "network", FirstSeen: stagingNow(), LastSeen: stagingNow()})
		if e != nil {
			s.degraded.Store(true)
			stageError(w, 500)
			return
		}
		asset, e = s.db.GetAsset(id, 1)
		if e != nil {
			s.degraded.Store(true)
			stageError(w, 500)
			return
		}
	}
	sum := sha256.Sum256(raw)
	snapshot := assessment.Snapshot{TenantID: 1, Source: name, Provenance: "authorized sanitized import sha256:" + hex.EncodeToString(sum[:]), ObservedAt: stagingNow().Unix(), Scope: []int64{asset.ID}, Assets: []model.Asset{*asset}, Coverage: []assessment.Coverage{{AssetID: asset.ID, Status: "partial"}}}
	for _, n := range findings {
		fp := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s", name, asset.ID, n.SourceID)))
		f := model.Finding{TenantID: 1, AssetID: asset.ID, Scanner: name, ScannerFindingID: n.SourceID, Category: "import", Title: n.Title, Severity: n.Severity, Port: n.Port, Protocol: n.Protocol, Service: n.Service, Evidence: n.Evidence, FingerprintHash: hex.EncodeToString(fp[:]), State: model.StateOpen, DiscoveredAt: stagingNow()}
		id, _, e := s.db.UpsertFinding(&f)
		if e != nil {
			s.degraded.Store(true)
			stageError(w, 500)
			return
		}
		stored, e := s.db.GetFinding(id, 1)
		if e != nil || stored == nil {
			s.degraded.Store(true)
			stageError(w, 500)
			return
		}
		snapshot.Findings = append(snapshot.Findings, *stored)
	}
	if st, err := loadStagingState(s.root); err == nil {
		if n := st.Last[name]; n != "" {
			var old stagingObservation
			b, e := stagingPrivate(filepath.Join(s.root, "evidence", n+".json"), 4<<20)
			if e != nil || json.Unmarshal(b, &old) != nil {
				s.degraded.Store(true)
				stageError(w, 500)
				return
			}
			if waitLocalObservation(ctx, old.Snapshot.ObservedAt) != nil {
				s.degraded.Store(true)
				stageError(w, 500)
				return
			}
			snapshot.ObservedAt = stagingNow().Unix()
		}
	}
	snapshot, e = assessment.Baseline(snapshot)
	if e != nil {
		s.degraded.Store(true)
		stageError(w, 500)
		return
	}
	artifact, e := s.saveObservation(ctx, snapshot, raw)
	if e != nil {
		s.degraded.Store(true)
		stageError(w, 500)
		return
	}
	stageJSON(w, 200, map[string]any{"artifact": artifact, "findings": len(snapshot.Findings), "health": "healthy"})
}
func (s *stagingRuntime) propose(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, e := loadStagingState(s.root)
	if e != nil || st.Proposal != nil {
		stageError(w, 409)
		return
	}
	if e = s.authorize(r.Context(), "local-config"); e != nil {
		stageError(w, 403)
		return
	}
	var o stagingObservation
	n := st.Last[localconfig.Source]
	if !stagingSafeName(n) {
		stageError(w, 409)
		return
	}
	raw, e := stagingPrivate(filepath.Join(s.root, "evidence", n+".json"), 4<<20)
	if e != nil || stagingStrict(raw, &o) != nil || len(o.Snapshot.Findings) != 1 {
		stageError(w, 409)
		return
	}
	now := stagingNow()
	cfg := operator.LocalRemediationConfig{TenantID: 1, FindingID: o.Snapshot.Findings[0].ID, GraphAdmissionSHA256: s.cfg.GraphSHA, TaskID: "staging-remediation", EvidenceDir: filepath.Join(s.root, "evidence"), NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(10 * time.Minute), Allow: true, RequireApproval: true, Classification: modelrouter.ClassificationPublic, Principal: "staging-service-2", Subject: "staging-agent-3", Reviewer: "staging-human-1"}
	h, e := operator.NewLocalRemediationHost(s.db, cfg, s.backend, s.anchor)
	if e == nil {
		e = h.Propose(r.Context())
	}
	if e != nil {
		stageError(w, 403)
		return
	}
	id, e := h.CreateWorkflow()
	if e != nil {
		s.degraded.Store(true)
		stageError(w, 500)
		return
	}
	st.Proposal = &cfg
	st.WorkflowID = id
	if stagingWrite(filepath.Join(s.root, "state.json"), st) != nil {
		s.degraded.Store(true)
		stageError(w, 500)
		return
	}
	s.host = h
	stageJSON(w, 200, map[string]any{"workflow_id": id, "approval_required": true})
}
func (s *stagingRuntime) approve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.host == nil || s.authorize(r.Context(), "local-config") != nil {
		stageError(w, 403)
		return
	}
	u := api.StagingUser(r)
	if u == nil || u.ID != 1 || s.host.Approve(r.Context(), "staging-human-1") != nil {
		stageError(w, 403)
		return
	}
	stageJSON(w, 200, map[string]bool{"approved": true})
}
func (s *stagingRuntime) Execute(ctx context.Context, c workflow.ActionConfig) (*workflow.ActionResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.host == nil || s.authorize(ctx, "local-config") != nil || s.internalIdentity(ctx, 3, auth.PrincipalAgent) != nil {
		return nil, stagingDenied()
	}
	result, e := s.host.Execute(ctx, c)
	if e != nil {
		if !errors.Is(e, execution.ErrDenied) && !errors.Is(e, execution.ErrApprovalRequired) {
			s.degraded.Store(true)
		}
		return nil, e
	}
	name := sha256.Sum256([]byte("staging-remediation"))
	filename := hex.EncodeToString(name[:]) + ".json"
	raw, e := stagingPrivate(filepath.Join(s.root, "evidence", filename), 4<<20)
	if e != nil {
		s.degraded.Store(true)
		return nil, e
	}
	var bundle operator.LocalRemediationBundle
	if stagingStrict(raw, &bundle) != nil || bundle.Receipt == nil {
		s.degraded.Store(true)
		return nil, stagingDenied()
	}
	if e = s.trustArtifact(filename, raw, bundle.Receipt.Anchor.Block.SignerPubKey[:], &bundle.Expectations); e != nil {
		s.degraded.Store(true)
		return nil, e
	}
	return result, nil
}
func (s *stagingRuntime) control(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var req struct {
		Kind     string `json:"kind"`
		ID       string `json:"id"`
		Disabled bool   `json:"disabled"`
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 4097))
	if e != nil || len(b) > 4096 || stagingStrict(b, &req) != nil {
		stageError(w, 400)
		return
	}
	st, e := loadStagingState(s.root)
	if e != nil {
		s.degraded.Store(true)
		stageError(w, 500)
		return
	}
	switch req.Kind {
	case "environment":
		if req.ID != s.cfg.Environment {
			stageError(w, 400)
			return
		}
		st.Enabled = !req.Disabled
	case "principal":
		if req.ID != "1" && req.ID != "2" && req.ID != "3" && req.ID != "4" {
			stageError(w, 400)
			return
		}
		st.DisabledPrincipals[req.ID] = req.Disabled
	case "connector":
		if req.ID != "local-config" && s.cfg.Imports[req.ID] == "" {
			stageError(w, 400)
			return
		}
		st.DisabledConnectors[req.ID] = req.Disabled
	case "revoke":
		if !req.Disabled || !stagingSafeName(req.ID) {
			stageError(w, 400)
			return
		}
		st.Revoked[req.ID] = true
	case "breaker":
		if req.ID != "local-config" && s.cfg.Imports[req.ID] == "" {
			stageError(w, 400)
			return
		}
		if req.Disabled {
			st.Failures[req.ID] = 3
		} else {
			st.Failures[req.ID] = 0
		}
	default:
		stageError(w, 400)
		return
	}
	if s.audit(r.Context(), "staging.control", req) != nil || stagingWrite(filepath.Join(s.root, "state.json"), st) != nil {
		s.degraded.Store(true)
		stageError(w, 500)
		return
	}
	stageJSON(w, 200, map[string]bool{"saved": true})
}
func (s *stagingRuntime) target(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/config" {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(s.root, "target.json")
	switch r.Method {
	case http.MethodGet:
	case http.MethodPut:
		b, e := io.ReadAll(io.LimitReader(r.Body, 4097))
		if e != nil || !bytes.Equal(b, []byte(`{"secure":true}`)) {
			stageError(w, 403)
			return
		}
		if stagingWriteBytes(path, b) != nil {
			s.degraded.Store(true)
			stageError(w, 500)
			return
		}
	default:
		stageError(w, 405)
		return
	}
	raw, e := stagingPrivate(path, 4096)
	if e != nil {
		s.degraded.Store(true)
		stageError(w, 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}
func (s *stagingRuntime) serve(ctx context.Context) error {
	if s.cfg.Hardening != nil {
		return s.serveHardened(ctx)
	}
	apiListener, e := net.Listen("tcp4", s.cfg.Listen)
	if e != nil {
		return e
	}
	defer apiListener.Close()
	targetListener, e := net.Listen("tcp4", s.cfg.Target)
	if e != nil {
		return e
	}
	defer targetListener.Close()
	apiServer := &http.Server{Handler: http.MaxBytesHandler(s.server, 1<<20), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 12 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 15 * time.Second}
	targetServer := &http.Server{Handler: http.HandlerFunc(s.target), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second}
	errs := make(chan error, 2)
	go func() { errs <- apiServer.Serve(apiListener) }()
	go func() { errs <- targetServer.Serve(targetListener) }()
	fmt.Fprintln(os.Stdout, `{"event":"staging.started","environment":"staging-local"}`)
	var result error
	select {
	case <-ctx.Done():
	case e := <-errs:
		if !errors.Is(e, http.ErrServerClosed) {
			result = e
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	a := apiServer.Shutdown(shutdown)
	b := targetServer.Shutdown(shutdown)
	_ = apiServer.Close()
	_ = targetServer.Close()
	fmt.Fprintln(os.Stdout, `{"event":"staging.stopped"}`)
	return errors.Join(result, a, b)
}

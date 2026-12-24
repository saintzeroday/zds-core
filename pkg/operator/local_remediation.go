package operator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/egress"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
	"github.com/saintzeroday/zds-core/pkg/proof"
	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/workflow"
)

const LocalRemediationAction = "remediate_local_config"
const LocalRemediationVersion = "local-config-remediation-v1"

type LocalRemediationConfig struct {
	GraphAdmissionSHA256         string
	Principal, Subject, Reviewer string
	TenantID, FindingID          int64
	TaskID, EvidenceDir          string
	NotBefore, ExpiresAt         time.Time
	Allow, RequireApproval       bool
	Classification               modelrouter.Classification
	Note                         string
}

// LocalRemediationBundle retains the full lineage and separate trusted-host
// verification pins. Exporting a bundle does not make its own pins trustworthy.
type LocalRemediationBundle struct {
	Finding      model.Finding         `json:"finding"`
	Receipt      *proof.Receipt        `json:"receipt"`
	Expectations proof.Expectations    `json:"expectations"`
	Action       []byte                `json:"action"`
	Evidence     []proof.EvidenceInput `json:"evidence"`
	Measurement  proof.EvidenceInput   `json:"measurement"`
	Proposal     []byte                `json:"proposal"`
}

type LocalRemediationHost struct {
	mu         sync.Mutex
	db         *store.DB
	config     LocalRemediationConfig
	backend    *execution.LoopbackHTTPBackend
	anchor     chain.Anchor
	principal  *store.SyntheticPrincipal
	reviewer   *store.SyntheticReviewer
	request    store.SyntheticRequest
	local      *store.LocalExecution
	finding    model.Finding
	desired    []byte
	proposed   bool
	workflowID int64
}

// LocalAuditRecorder is trusted host wiring. Execution emits bounded metadata;
// this adapter reuses Core's append-only Authority audit resource.
type LocalAuditRecorder struct{ DB *store.DB }

func (r LocalAuditRecorder) Record(e execution.Event) error {
	if r.DB == nil {
		return execution.ErrDenied
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = r.DB.InsertAuditEvent(e.TenantID, e.Type, "local-runtime", "", "", "synthetic_authority", e.TaskID, "bounded local runtime event", true, string(raw))
	return err
}

func NewLocalRemediationHost(db *store.DB, c LocalRemediationConfig, b *execution.LoopbackHTTPBackend, anchor chain.Anchor) (*LocalRemediationHost, error) {
	if db == nil || b == nil || anchor == nil || !anchor.Enabled() || c.TenantID <= 0 || c.FindingID <= 0 || c.TaskID == "" || !filepath.IsAbs(c.EvidenceDir) {
		return nil, execution.ErrDenied
	}
	info, err := os.Lstat(c.EvidenceDir)
	resolved, re := filepath.EvalSymlinks(c.EvidenceDir)
	if err != nil || re != nil || resolved != c.EvidenceDir || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, execution.ErrDenied
	}
	if c.Principal == "" {
		c.Principal = "local-owner"
	}
	if c.Subject == "" {
		c.Subject = "local-remediator"
	}
	if c.Reviewer == "" {
		c.Reviewer = "local-reviewer"
	}
	desired, decision, privacyErr := egress.PrepareLoopbackConfig(c.Classification, true, c.Note)
	raw, _ := json.Marshal(decision)
	_, err = db.InsertAuditEvent(c.TenantID, "local.egress.proposal", "local-owner", "", "", "synthetic_authority", c.TaskID, "configuration payload eligibility", privacyErr == nil, string(raw))
	if err != nil {
		return nil, err
	}
	if privacyErr != nil {
		return nil, privacyErr
	}
	// Drop original text immediately; only approved sanitized bytes enter state.
	c.Note = ""
	f, err := db.GetFinding(c.FindingID, c.TenantID)
	if err != nil || f == nil || f.Scanner != "local-config-http-v1" || f.ScannerFindingID != "secure-disabled" || f.Service != b.Endpoint() || (f.State != model.StateOpen && f.State != model.StateInRemediation) {
		return nil, execution.ErrDenied
	}
	asset, err := db.GetAsset(f.AssetID, c.TenantID)
	if err != nil || asset == nil || asset.IPAddress != "127.0.0.1" {
		return nil, execution.ErrDenied
	}
	limits := execution.DefaultLimits()
	limits.TimeoutSeconds = 10
	limits.OutputBytes = 4096
	limits.ArtifactBytes = 8192
	command := execution.Command{Argv: []string{"http-put-config"}}
	validation := []execution.Validation{{Name: "http-readback-config", Command: execution.Command{Argv: []string{"http-readback-config"}}}}
	task := execution.TaskSpec{TaskID: c.TaskID, TenantID: c.TenantID, WorkerID: c.Subject, WorkerRole: "remediator", Backend: b.Name(), Image: b.Image(), Capabilities: execution.CapabilityPolicy{Network: execution.NetworkPolicy{Mode: "loopback", Allow: []string{b.Endpoint()}}}, Limits: limits, Command: command, Validation: validation, Inputs: map[string][]byte{"config.json": desired}, ExpectedArtifacts: []string{"response.json"}}
	action := execution.ActionRequest{TenantID: c.TenantID, TaskID: c.TaskID, Kind: "execute", Target: b.Endpoint(), Command: command}
	policy := execution.Policy{Version: LocalRemediationVersion, TenantID: c.TenantID, TaskID: c.TaskID, Backend: b.Name(), Images: []string{b.Image()}, Max: limits, Validation: validation, LoopbackURL: b.Endpoint()}
	p, reviewer, _, err := db.NewSyntheticAuthority(store.SyntheticFixture{TenantID: c.TenantID, Principal: c.Principal, Subject: c.Subject, Reviewer: c.Reviewer, BudgetID: c.TaskID, LimitUnits: 1, MaxReservationUnits: 1, NotBefore: c.NotBefore, ExpiresAt: c.ExpiresAt, Policy: policy, Action: action})
	if err != nil {
		return nil, err
	}
	req := store.SyntheticRequest{Key: c.TaskID, GrantID: c.TaskID, GrantVersion: 1, MaxUnits: 1, Task: task, Action: action}
	if c.RequireApproval {
		req.ApprovalID = c.TaskID
	}
	if c.GraphAdmissionSHA256 != "" {
		if len(c.GraphAdmissionSHA256) != 64 {
			return nil, execution.ErrDenied
		}
		if _, err := hex.DecodeString(c.GraphAdmissionSHA256); err != nil {
			return nil, execution.ErrDenied
		}
		req.Task.Prompt = "graph-admission-sha256:" + c.GraphAdmissionSHA256
	}
	local, err := p.NewLoopbackExecution(req, b, LocalAuditRecorder{db})
	if err != nil {
		return nil, err
	}
	return &LocalRemediationHost{db: db, config: c, backend: b, anchor: anchor, principal: p, reviewer: reviewer, request: req, local: local, finding: *f, desired: bytes.Clone(desired)}, nil
}

// Propose freezes the desired input separately from dispatch. It issues a grant
// only under explicit host policy and never sends an HTTP request.
func (h *LocalRemediationHost) Propose(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.config.Allow {
		_, err := h.db.InsertAuditEvent(h.config.TenantID, "local.remediation.denied", "local-owner", "", "", "synthetic_authority", h.config.TaskID, "host policy denied", false, "{}")
		return errors.Join(execution.ErrDenied, err)
	}
	if err := diagnosticAllowed(h.principal.CreateBudget(ctx)); err != nil {
		return err
	}
	c := h.config
	grant := store.SyntheticGrant{ID: c.TaskID, Version: 1, TenantID: c.TenantID, Issuer: h.config.Principal, Subject: h.config.Subject, BudgetID: c.TaskID, MaxUnits: 1, NotBefore: c.NotBefore, ExpiresAt: c.ExpiresAt, RequireApproval: c.RequireApproval}
	if err := diagnosticAllowed(h.principal.Issue(ctx, grant, h.request.Task, h.request.Action)); err != nil {
		return err
	}
	h.proposed = true
	return nil
}

func (h *LocalRemediationHost) Approve(ctx context.Context, actor string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.proposed || !h.config.RequireApproval || actor != h.config.Reviewer {
		return execution.ErrDenied
	}
	return diagnosticAllowed(h.reviewer.Approve(ctx, h.request, h.config.ExpiresAt))
}

func (h *LocalRemediationHost) Run(ctx context.Context) (*LocalRemediationBundle, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.proposed || !h.config.Allow {
		return nil, execution.ErrDenied
	}
	result, err := h.local.Run(ctx)
	if err != nil {
		return nil, err
	}
	if result.Status != "awaiting_review" {
		return nil, execution.ErrDenied
	}
	req, err := h.local.ProofRequest(h.finding)
	if err != nil {
		return nil, err
	}
	proposal, _ := json.Marshal(h.request)
	binding := req.Remediation.Finding
	req.Evidence = append(req.Evidence, proof.EvidenceInput{Reference: proof.EvidenceRef{ID: h.config.TaskID + "-proposal", Finding: binding, Digest: sha256.Sum256(proposal), Kind: proof.Proposal, Source: LocalRemediationVersion, Provenance: "host approved sanitized proposal before dispatch", CollectedAt: result.StartedAt.Unix()}, Data: proposal})
	checks := []proof.CheckExpectation{{Name: "independent-config-readback", ExpectedDigest: sha256.Sum256(h.desired)}}
	var measurement proof.EvidenceInput
	verifier := proof.TrustedVerifier{ID: "local-independent-readback", Checks: checks, Verify: func(ctx context.Context, in proof.LifecycleInput, inputDigest [32]byte) (proof.VerificationResult, error) {
		if in.Remediation != req.Remediation || !reflect.DeepEqual(in.Evidence, []proof.EvidenceRef{req.Evidence[0].Reference, req.Evidence[1].Reference}) {
			return proof.VerificationResult{}, execution.ErrDenied
		}
		raw, err := h.backend.Observe(ctx, h.config.TenantID, h.config.TaskID)
		if err != nil {
			return proof.VerificationResult{}, err
		}
		measurement = proof.EvidenceInput{Reference: proof.EvidenceRef{ID: h.config.TaskID + "-independent-readback", Finding: binding, Digest: sha256.Sum256(raw), Kind: proof.Observation, Source: "independent-loopback-get", Provenance: "fresh GET after action and manager validation", CollectedAt: time.Now().Unix()}, Data: raw}
		return proof.VerificationResult{InputDigest: inputDigest, Checks: []proof.CheckReceipt{{Name: checks[0].Name, ExpectedDigest: checks[0].ExpectedDigest, ActualDigest: sha256.Sum256(raw), Passed: bytes.Equal(raw, h.desired)}}, Evidence: measurement}, nil
	}}
	adapter, err := proof.New(h.anchor, verifier)
	if err != nil {
		return nil, err
	}
	receipt, err := adapter.Create(ctx, req)
	if err != nil {
		_, auditErr := h.db.InsertAuditEvent(h.config.TenantID, "local.remediation.verification_failed", "local-independent-readback", "", "", "synthetic_authority", h.config.TaskID, "independent verification failed; finding unchanged", false, "{}")
		return nil, errors.Join(err, auditErr)
	}
	encoded, err := proof.Encode(receipt)
	if err != nil {
		return nil, err
	}
	expect := proof.Expectations{RecordID: req.RecordID, Finding: binding, VerifierID: verifier.ID, Checks: checks, SigningKey: bytes.Clone(receipt.Anchor.Block.SignerPubKey[:])}
	bundle := &LocalRemediationBundle{h.finding, receipt, expect, req.RemediationData, req.Evidence, measurement, proposal}
	if err := VerifyLocalRemediationBundle(bundle, expect); err != nil {
		return nil, err
	}
	// Retain exact sidecars before committing the finding transition. A failed
	// file/DB commit leaves a claimed action for inspection, never an automatic retry.
	raw, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	name := sha256.Sum256([]byte(h.config.TaskID))
	file, err := os.OpenFile(filepath.Join(h.config.EvidenceDir, hex.EncodeToString(name[:])+".json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	_, writeErr := file.Write(raw)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err = errors.Join(writeErr, syncErr, closeErr); err != nil {
		return nil, err
	}
	if err = h.principal.CompleteLocalRemediation(ctx, h.local, h.finding, encoded, expect, req.Evidence, measurement); err != nil {
		return nil, err
	}
	return bundle, nil
}

func VerifyLocalRemediationBundle(b *LocalRemediationBundle, expect proof.Expectations) error {
	if b == nil {
		return execution.ErrDenied
	}
	binding, err := proof.BindFinding(b.Finding)
	if err != nil || binding != expect.Finding {
		return execution.ErrDenied
	}
	raw, err := proof.Encode(b.Receipt)
	if err != nil {
		return err
	}
	receipt, err := proof.VerifyOffline(raw, expect)
	if err != nil {
		return err
	}
	if len(b.Evidence) != 2 || !bytes.Equal(b.Proposal, b.Evidence[1].Data) {
		return execution.ErrDenied
	}
	return proof.VerifyEvidenceSet(receipt, b.Action, b.Evidence, b.Measurement)
}

// CreateWorkflow registers one exact frozen proposal through the existing engine.
// Host approval must occur separately before calling its HTTP execute route.
func (h *LocalRemediationHost) CreateWorkflow() (int64, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.proposed || h.workflowID != 0 {
		return 0, execution.ErrDenied
	}
	steps := []workflow.WorkflowStep{{StepNumber: 1, Name: "remediate and independently verify local configuration", Action: LocalRemediationAction, Config: map[string]string{"task_id": h.config.TaskID}, TimeoutSecs: 15, OnFailure: "stop"}}
	raw, _ := json.Marshal(steps)
	id, err := h.db.InsertWorkflow(h.config.TenantID, LocalRemediationVersion, "one bounded loopback configuration remediation", "manual", "{}", string(raw))
	if err == nil {
		h.workflowID = id
	}
	return id, err
}

func (h *LocalRemediationHost) Execute(ctx context.Context, c workflow.ActionConfig) (*workflow.ActionResult, error) {
	h.mu.Lock()
	valid := c.TenantID == h.config.TenantID && c.WorkflowID == h.workflowID && h.workflowID > 0 && c.WorkflowName == LocalRemediationVersion && reflect.DeepEqual(c.Config, map[string]string{"task_id": h.config.TaskID})
	h.mu.Unlock()
	if !valid {
		return nil, execution.ErrDenied
	}
	bundle, err := h.Run(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := proof.Encode(bundle.Receipt)
	return &workflow.ActionResult{Output: string(raw), ExternalID: h.config.TaskID}, err
}

// RestoreWorkflow validates the durable frozen step before reconnecting a host
// after restart. It never replays claimed execution or grants fresh approval.
func (h *LocalRemediationHost) RestoreWorkflow(id int64) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.proposed || h.workflowID != 0 {
		return execution.ErrDenied
	}
	wf, err := h.db.GetWorkflow(id, h.config.TenantID)
	if err != nil || wf == nil || wf.Name != LocalRemediationVersion {
		return execution.ErrDenied
	}
	var steps []workflow.WorkflowStep
	if json.Unmarshal([]byte(wf.StepsJSON), &steps) != nil || len(steps) != 1 || steps[0].Action != LocalRemediationAction || !reflect.DeepEqual(steps[0].Config, map[string]string{"task_id": h.config.TaskID}) {
		return execution.ErrDenied
	}
	h.workflowID = id
	return nil
}

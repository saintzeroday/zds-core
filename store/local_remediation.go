package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/proof"
)

// CompleteLocalRemediation is the privileged host state transition used by the bounded local
// remediation host. The caller supplies independently retained verifier/key pins;
// the completed Authority handle additionally binds the actual action/result.
// Receipt availability, exact sidecars, snapshot CAS and audit all precede commit.
func (p *SyntheticPrincipal) CompleteLocalRemediation(ctx context.Context, h *LocalExecution, f model.Finding, raw []byte, expect proof.Expectations, evidence []proof.EvidenceInput, measurement proof.EvidenceInput) error {
	if p == nil || p.authority == nil || h == nil || h.authority != p.authority {
		return execution.ErrDenied
	}
	backend, ok := h.backend.(*execution.LoopbackHTTPBackend)
	if !ok || backend == nil || f.Scanner != "local-config-http-v1" || f.ScannerFindingID != "secure-disabled" || f.Service != backend.Endpoint() {
		return execution.ErrDenied
	}
	req, err := h.ProofRequest(f)
	if err != nil {
		return err
	}
	receipt, err := proof.VerifyOffline(raw, expect)
	if err != nil {
		return err
	}
	if receipt.Lifecycle.Input.Remediation != req.Remediation || receipt.Lifecycle.Input.RecordID != req.RecordID || len(evidence) < len(req.Evidence) {
		return errors.New("remediation lineage mismatch")
	}
	for i, e := range req.Evidence {
		if evidence[i].Reference != e.Reference {
			return errors.New("remediation result mismatch")
		}
	}
	if err := proof.VerifyEvidenceSet(receipt, req.RemediationData, evidence, measurement); err != nil {
		return err
	}
	db := h.authority.db
	db.upsertMu.Lock()
	defer db.upsertMu.Unlock()
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Acquire writer ownership before inspecting the exact finding snapshot.
	if _, err = tx.ExecContext(ctx, `UPDATE findings SET state=state WHERE id=? AND tenant_id=?`, f.ID, f.TenantID); err != nil {
		return err
	}
	current, err := getFinding(tx, f.ID, f.TenantID)
	if err != nil || current == nil {
		return errors.New("remediation finding unavailable")
	}
	binding, err := proof.BindFinding(*current)
	if err != nil || binding != receipt.Lifecycle.Input.Finding || (current.State != model.StateOpen && current.State != model.StateInRemediation) {
		return errors.New("remediation finding changed")
	}
	if _, err = tx.ExecContext(ctx, `UPDATE findings SET state=?,remediated_at=?,updated_at=? WHERE id=? AND tenant_id=?`, model.StateRemediated, time.Now().UTC(), time.Now().UTC(), f.ID, f.TenantID); err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	metadata, _ := json.Marshal(map[string]string{"receipt_sha256": hex.EncodeToString(digest[:]), "record_id": req.RecordID})
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_events(tenant_id,action,user_id,username,ip_address,resource,resource_id,detail,success,metadata) VALUES(?,?,?,?,?,?,?,?,?,?)`, f.TenantID, "local.remediation.verified", h.authority.fixture.Subject, "", "", "synthetic_authority", h.request.Key, "verified finding transition", true, string(metadata))
	if err != nil {
		return err
	}
	return tx.Commit()
}

// ReopenLocalConfigurationFinding records a newly observed recurrence. Collection
// never asserts remediation; only this scanner's exact endpoint may reopen it.
func (db *DB) ReopenLocalConfigurationFinding(ctx context.Context, tenant, id int64, endpoint, observationSHA string) error {
	if len(observationSHA) != 64 {
		return errors.New("invalid local observation hash")
	}
	if _, err := hex.DecodeString(observationSHA); err != nil {
		return errors.New("invalid local observation hash")
	}
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE findings SET state=?,remediated_at=NULL,updated_at=? WHERE id=? AND tenant_id=? AND scanner='local-config-http-v1' AND scanner_finding_id='secure-disabled' AND service=? AND state=?`, model.StateOpen, time.Now().UTC(), id, tenant, endpoint, model.StateRemediated)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		_, err = tx.ExecContext(ctx, `INSERT INTO audit_events(tenant_id,action,user_id,username,ip_address,resource,resource_id,detail,success,metadata) VALUES(?,?,?,?,?,?,?,?,?,?)`, tenant, "local.finding.reopened", "local-collector", "", "", "synthetic_authority", observationSHA, "observed configuration recurrence", true, "{}")
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

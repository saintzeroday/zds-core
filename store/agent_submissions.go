package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/sentinel"
	"github.com/google/uuid"
)

const MaxAgentSubmissionBytes = 10 << 20
const maxAgentSubmissionItems = 10000

var (
	ErrAgentSubmissionInvalid  = errors.New("invalid agent submission")
	ErrAgentSubmissionNotFound = errors.New("agent submission owner not found")
	ErrAgentSubmissionConflict = errors.New("agent submission conflicts with retained evidence")
)

type agentResultSQL struct {
	ctx context.Context
	tx  *sql.Tx
}

func (a agentResultSQL) Exec(query string, args ...any) (sql.Result, error) {
	return a.tx.ExecContext(a.ctx, query, args...)
}
func (a agentResultSQL) QueryRow(query string, args ...any) *sql.Row {
	return a.tx.QueryRowContext(a.ctx, query, args...)
}

// AcceptAgentResults applies a validated collection batch and its raw evidence
// atomically. Agent/tenant/asset identity is loaded in the same write transaction;
// submitted payloads never select their tenant. Optional v2 identities bind an
// exact digest to that owner, so a lost acknowledgement can be retried safely.
// Receipts must not be pruned independently of the supported retry horizon.
func (db *DB) AcceptAgentResults(ctx context.Context, req agent.ResultSubmission) error {
	if req.AgentID == "" || len(req.Results) == 0 || len(req.Results) > MaxAgentSubmissionBytes || !json.Valid(req.Results) {
		return ErrAgentSubmissionInvalid
	}
	if req.SubmissionID != "" {
		id, err := uuid.Parse(req.SubmissionID)
		if err != nil || id.String() != req.SubmissionID {
			return ErrAgentSubmissionInvalid
		}
	}
	var software []agent.SoftwareItem
	var ports []agent.OpenPort
	var info agent.SystemInfo
	switch req.ScanType {
	case "software_inventory":
		if err := json.Unmarshal(req.Results, &software); err != nil || len(software) > maxAgentSubmissionItems {
			return ErrAgentSubmissionInvalid
		}
	case "open_ports":
		if err := json.Unmarshal(req.Results, &ports); err != nil || len(ports) > maxAgentSubmissionItems {
			return ErrAgentSubmissionInvalid
		}
	case "system_info":
		if err := json.Unmarshal(req.Results, &info); err != nil {
			return ErrAgentSubmissionInvalid
		}
	case "running_services", "installed_patches":
	case "sentinel_triage":
		var report sentinel.TriageReport
		if err := json.Unmarshal(req.Results, &report); err != nil {
			return ErrAgentSubmissionInvalid
		}
		if err := sentinel.ValidateReport(report); err != nil {
			return ErrAgentSubmissionInvalid
		}
	case "sentinel_containment_receipt":
		var receipt sentinel.ContainmentReceipt
		if err := json.Unmarshal(req.Results, &receipt); err != nil || receipt.OrderID == "" || receipt.Action == "" {
			return ErrAgentSubmissionInvalid
		}
	default:
		return ErrAgentSubmissionInvalid
	}
	db.upsertMu.Lock()
	defer db.upsertMu.Unlock()
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	conn := agentResultSQL{ctx: ctx, tx: tx}
	// Acquire the write reservation before reading identity or dedup state.
	res, err := conn.Exec(`UPDATE agents SET agent_id=agent_id WHERE agent_id=?`, req.AgentID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrAgentSubmissionNotFound
	}
	var owner model.Agent
	owner.AgentID = req.AgentID
	if err := conn.QueryRow(`SELECT tenant_id,ip_address,hostname,os_family FROM agents WHERE agent_id=?`, req.AgentID).Scan(&owner.TenantID, &owner.IPAddress, &owner.Hostname, &owner.OSFamily); err != nil {
		return err
	}
	h := sha256.New()
	h.Write([]byte("zds-agent-results-v2\x00"))
	var length [8]byte
	for _, part := range [][]byte{[]byte(fmt.Sprint(owner.TenantID)), []byte(req.AgentID), []byte(req.ScanType), req.Results} {
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		h.Write(length[:])
		h.Write(part)
	}
	digestText := hex.EncodeToString(h.Sum(nil))
	if req.SubmissionID != "" {
		var previous string
		var tenantID int64
		err := conn.QueryRow(`SELECT tenant_id,payload_sha256 FROM agent_submission_receipts WHERE agent_id=? AND submission_id=?`, req.AgentID, req.SubmissionID).Scan(&tenantID, &previous)
		if err == nil {
			if previous != digestText || tenantID != owner.TenantID {
				return ErrAgentSubmissionConflict
			}
			return tx.Commit()
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	var assetID int64
	if req.ScanType == "software_inventory" || req.ScanType == "open_ports" {
		err := sql.ErrNoRows
		// An absent IP is not shared endpoint identity. Preserve the existing
		// nonlookup behavior and fail the transaction on an unrepresentable
		// second empty-IP asset instead of conflating two agents' evidence.
		if owner.IPAddress != "" {
			err = conn.QueryRow(`SELECT id FROM assets WHERE context='internal' AND ip_address=? AND tenant_id=?`, owner.IPAddress, owner.TenantID).Scan(&assetID)
		}
		if errors.Is(err, sql.ErrNoRows) {
			now := time.Now()
			assetID, err = insertAsset(conn, &model.Asset{TenantID: owner.TenantID, Context: "internal", IPAddress: owner.IPAddress, Hostname: owner.Hostname, OSFamily: owner.OSFamily, AssetType: "endpoint", AgentInstalled: true, FirstSeen: now, LastSeen: now})
		}
		if err != nil {
			return err
		}
	}
	for _, item := range software {
		if _, _, err := upsertSoftware(conn, &model.Software{TenantID: owner.TenantID, AssetID: assetID, Name: item.Name, Version: item.Version, Vendor: item.Vendor, Source: "agent"}); err != nil {
			return err
		}
	}
	for _, p := range ports {
		location := fmt.Sprintf("%d/%s", p.Port, p.Protocol)
		finding := &model.Finding{TenantID: owner.TenantID, AssetID: assetID, Scanner: "agent", Category: "port", Title: fmt.Sprintf("%d/%s %s", p.Port, p.Protocol, p.Process), Severity: "info", Port: p.Port, Protocol: p.Protocol, Service: p.Process, FingerprintHash: model.Fingerprint("agent", assetID, location, ""), DiscoveredAt: time.Now()}
		if _, _, err := upsertFinding(conn, finding); err != nil {
			return err
		}
	}
	if req.ScanType == "system_info" {
		if _, err := conn.Exec(`UPDATE agents SET os_family=?,os_version=?,updated_at=? WHERE agent_id=?`, info.OSFamily, info.OSVersion, time.Now(), req.AgentID); err != nil {
			return err
		}
	}
	if _, err := conn.Exec(`INSERT INTO agent_results(agent_id,scan_type,result_json) VALUES(?,?,?)`, req.AgentID, req.ScanType, string(req.Results)); err != nil {
		return err
	}
	if req.SubmissionID != "" {
		if _, err := conn.Exec(`INSERT INTO agent_submission_receipts(agent_id,submission_id,tenant_id,payload_sha256) VALUES(?,?,?,?)`, req.AgentID, req.SubmissionID, owner.TenantID, digestText); err != nil {
			return err
		}
	}
	return tx.Commit()
}

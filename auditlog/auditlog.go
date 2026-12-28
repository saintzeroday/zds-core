// Package auditlog provides immutable audit logging for security-relevant actions.
//
// Every API operation, scan, config change, and data access can be recorded as
// an AuditEvent with user attribution, IP address, resource context, and metadata.
// Events are stored in the audit_events table and cannot be updated or deleted
// (the store layer provides no UPDATE/DELETE operations for this table).
//
// Usage:
//
//	logger := auditlog.NewLogger(db)
//	logger.Record(tenantID, auditlog.ActionScanStarted, userID, username, "started AD scan")
//	logger.RecordFull(&auditlog.AuditEvent{...})  // for events with full context
//
// The Summary() method provides aggregate stats (total events, by action, unique
// users, failure count) for dashboard display.
package auditlog

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/store"
)

// UserAction represents an auditable action type. These are dot-separated
// strings following the pattern "domain.verb" (e.g. "auth.login", "data.export").
type UserAction string

const (
	ActionAuthLogin       UserAction = "auth.login"
	ActionAuthLoginFailed UserAction = "auth.login_failed"
	ActionAuthLogout      UserAction = "auth.logout"
	ActionDataAccess      UserAction = "data.access"
	ActionDataCreate      UserAction = "data.create"
	ActionDataUpdate      UserAction = "data.update"
	ActionDataDelete      UserAction = "data.delete"
	ActionDataExport      UserAction = "data.export"
	ActionConfigChange    UserAction = "config.change"
	ActionScanStarted     UserAction = "scan.started"
	ActionScanCompleted   UserAction = "scan.completed"
	ActionFindingCreated  UserAction = "finding.created"
	ActionFindingUpdated  UserAction = "finding.updated"
	ActionReportGenerated UserAction = "report.generated"
	ActionAPIKeyCreated   UserAction = "api_key.created"
	ActionAPIKeyRevoked   UserAction = "api_key.revoked"

	// EDR Shield actions.
	ActionEDRShieldAlert    UserAction = "edrshield.alert"
	ActionEDRShieldAck      UserAction = "edrshield.acknowledge"
	ActionLOLDriversSync    UserAction = "edrshield.loldrivers_sync"
	ActionEDRShieldBaseline UserAction = "edrshield.baseline"
)

// AuditEvent represents a single auditable event.
type AuditEvent struct {
	ID         int64             `json:"id"`
	TenantID   int64             `json:"tenant_id"`
	Timestamp  time.Time         `json:"timestamp"`
	Action     UserAction        `json:"action"`
	UserID     string            `json:"user_id"`
	Username   string            `json:"username"`
	IPAddress  string            `json:"ip_address"`
	Resource   string            `json:"resource"`
	ResourceID string            `json:"resource_id"`
	Detail     string            `json:"detail"`
	Success    bool              `json:"success"`
	Metadata   map[string]string `json:"metadata"`
}

// AuditLogSummary provides aggregate statistics for audit events.
type AuditLogSummary struct {
	TotalEvents  int            `json:"total_events"`
	ByAction     map[string]int `json:"by_action"`
	UniqueUsers  int            `json:"unique_users"`
	FailedEvents int            `json:"failed_events"`
}

// Logger wraps a store.DB to provide audit logging operations.
type Logger struct {
	db *store.DB
}

// NewLogger creates a new audit Logger backed by the given database.
func NewLogger(db *store.DB) *Logger {
	return &Logger{db: db}
}

// Record logs an audit event with common fields and anchors it in the ledger.
// Success defaults to true, and timestamp is set to the current UTC time.
func (l *Logger) Record(tenantID int64, action UserAction, userID, username, detail string) (int64, error) {
	return l.RecordFull(&AuditEvent{
		TenantID:  tenantID,
		Timestamp: time.Now().UTC().Truncate(time.Second),
		Action:    action,
		UserID:    userID,
		Username:  username,
		Detail:    detail,
		Success:   true,
	})
}

// RecordFull logs an audit event with all fields populated from the given AuditEvent.
func (l *Logger) RecordFull(evt *AuditEvent) (int64, error) {
	if evt.Timestamp.IsZero() {
		evt.Timestamp = time.Now().UTC().Truncate(time.Second)
	} else {
		evt.Timestamp = evt.Timestamp.UTC().Truncate(time.Second)
	}
	meta := "{}"
	if len(evt.Metadata) > 0 {
		b, err := json.Marshal(evt.Metadata)
		if err != nil {
			return 0, err
		}
		meta = string(b)
	}
	id, err := l.db.InsertAuditEventWithTime(
		evt.TenantID,
		evt.Timestamp,
		string(evt.Action),
		evt.UserID,
		evt.Username,
		evt.IPAddress,
		evt.Resource,
		evt.ResourceID,
		evt.Detail,
		evt.Success,
		meta,
	)
	if err != nil {
		return 0, err
	}

	// Anchor an immutable record of this audit event in the tamper-evidence ledger
	// (best-effort; only a hash is stored). Editing the audit row later then fails
	// `chain verify-record`. AnchorContent must match cmd/chain's recompute.
	if aerr := chain.Default.Append(fmt.Sprintf("audit:%d", id), chain.RecordAudit,
		chain.Hash([]byte(AnchorContent(evt, meta))), strconv.FormatInt(evt.TenantID, 10),
		anchorTimestamp(evt.Timestamp)); aerr != nil {
		log.Printf("auditlog: anchor audit:%d to ledger failed: %v", id, aerr)
	}
	return id, nil
}

// AnchorContent is the canonical v2 byte string hashed into the ledger for an
// audit event, covering username, IP address, and UTC timestamp in addition to
// core event fields.
func AnchorContent(evt *AuditEvent, meta string) string {
	return fmt.Sprintf("v2|%d|%d|%s|%s|%s|%s|%s|%s|%s|%t|%s",
		evt.TenantID, evt.Timestamp.UTC().Unix(), evt.Action,
		evt.UserID, evt.Username, evt.IPAddress,
		evt.Resource, evt.ResourceID, evt.Detail, evt.Success, meta)
}

// AnchorContentV1 computes the legacy v1 canonical audit hash string for
// verifying audit rows recorded before v1.0.1.
func AnchorContentV1(evt *AuditEvent, meta string) string {
	return fmt.Sprintf("%d|%s|%s|%s|%s|%s|%t|%s", evt.TenantID, evt.Action,
		evt.UserID, evt.Resource, evt.ResourceID, evt.Detail, evt.Success, meta)
}

func anchorTimestamp(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// Summary returns aggregate statistics for a tenant's audit events.
func (l *Logger) Summary(tenantID int64) (*AuditLogSummary, error) {
	total, failed, unique, err := l.db.AuditEventSummary(tenantID)
	if err != nil {
		return nil, err
	}

	rows, err := l.db.ListAuditEvents(tenantID, 0)
	if err != nil {
		return nil, err
	}

	byAction := make(map[string]int)
	for _, r := range rows {
		byAction[r.Action]++
	}

	return &AuditLogSummary{
		TotalEvents:  total,
		ByAction:     byAction,
		UniqueUsers:  unique,
		FailedEvents: failed,
	}, nil
}

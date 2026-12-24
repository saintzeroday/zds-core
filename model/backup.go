package model

import "time"

// BackupEntry represents one immutable scan result snapshot.
type BackupEntry struct {
	ID        int64  `json:"id"`
	TenantID  int64  `json:"tenant_id"`
	ScanRunID int64  `json:"scan_run_id"`

	BackupType string `json:"backup_type"` // "scan_result", "manual"
	Status     string `json:"status"`      // "pending", "complete", "verified", "failed"

	// What was captured.
	FindingCount int    `json:"finding_count"`
	DataJSON     string `json:"data_json"` // serialized findings

	// Immutability — hash chain and HMAC.
	ContentHash   string `json:"content_hash"`
	PreviousHash  string `json:"previous_hash"`
	HMACSignature string `json:"hmac_signature"`
	MerkleRoot    string `json:"merkle_root"`

	Immutable  bool      `json:"immutable"`
	CreatedAt  time.Time `json:"created_at"`
	VerifiedAt time.Time `json:"verified_at,omitempty"`
}

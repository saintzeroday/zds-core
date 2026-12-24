package model

import "time"

// ScanRun records one execution of a scanning tool against a target, including
// the paths to saved artifacts and a Merkle root over them for tamper evidence.
type ScanRun struct {
	ID            int64     `json:"id"`
	TenantID      int64     `json:"tenant_id"`
	Tool          string    `json:"tool"`
	Target        string    `json:"target"`
	StartTime     time.Time `json:"start_time"`
	EndTime       time.Time `json:"end_time"`
	Status        string    `json:"status"` // "running", "completed", "failed"
	ArtifactPaths string    `json:"artifact_paths"`
	MerkleRoot    string    `json:"merkle_root"`
}

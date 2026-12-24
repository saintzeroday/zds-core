package integrity

import (
	"encoding/hex"

	"github.com/saintzeroday/zds-core/model"
)

// VerifyResult holds the outcome of an integrity verification.
type VerifyResult struct {
	ScanID       int64  `json:"scan_id"`
	StoredRoot   string `json:"stored_root"`
	ComputedRoot string `json:"computed_root"`
	Match        bool   `json:"match"`
	FindingCount int    `json:"finding_count"`
}

// VerifyScanRun rebuilds the Merkle tree from the given findings and
// compares the computed root against the stored root hash.
func VerifyScanRun(findings []model.Finding, storedRoot string) (*VerifyResult, error) {
	computed := HashScanRun(findings)
	computedHex := hex.EncodeToString(computed)

	return &VerifyResult{
		StoredRoot:   storedRoot,
		ComputedRoot: computedHex,
		Match:        computedHex == storedRoot,
		FindingCount: len(findings),
	}, nil
}

// Package backup provides tamper-evident integrity for evidence backups of scan
// results. Each model.BackupEntry is sealed into an append-only hash chain: its
// content is SHA-256 hashed, linked to the previous entry's hash, and signed with
// an HMAC-SHA256 keyed by a server secret.
//
// SealBackup is the normal entry point (hash + link + sign + mark complete).
// VerifySignature detects content/signature tampering of a single entry;
// VerifyChain walks an ordered slice and reports the first broken link, which is
// how deletion or reordering of an interior entry is caught.
//
// Where to look if it breaks: a failing VerifySignature means either the
// ContentHash changed or the wrong serverKey was supplied; a VerifyChain break at
// index i means entry i's PreviousHash no longer matches entry i-1's ContentHash
// (entries must be passed in chain order).
package backup

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"

	"github.com/saintzeroday/zds-core/model"
)

// Backup type constants.
const (
	TypeScanResult = "scan_result"
	TypeManual     = "manual"
)

// Backup status constants.
const (
	StatusPending  = "pending"
	StatusComplete = "complete"
	StatusVerified = "verified"
	StatusFailed   = "failed"
)

// ComputeContentHash produces a SHA-256 hex digest of the backup data.
func ComputeContentHash(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

// SignBackup computes HMAC-SHA256 over ContentHash using serverKey.
func SignBackup(entry *model.BackupEntry, serverKey []byte) {
	mac := hmac.New(sha256.New, serverKey)
	mac.Write([]byte(entry.ContentHash))
	entry.HMACSignature = hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature checks that HMACSignature matches.
func VerifySignature(entry *model.BackupEntry, serverKey []byte) bool {
	mac := hmac.New(sha256.New, serverKey)
	mac.Write([]byte(entry.ContentHash))
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(entry.HMACSignature))
}

// VerifyChain checks hash chain integrity. Returns (true, -1) if valid,
// or (false, idx) at first broken link.
func VerifyChain(entries []model.BackupEntry) (valid bool, brokenAt int) {
	if len(entries) == 0 {
		return true, -1
	}
	for i := 1; i < len(entries); i++ {
		if entries[i].PreviousHash != entries[i-1].ContentHash {
			return false, i
		}
	}
	return true, -1
}

// SealBackup finalizes a backup entry: computes content hash, links
// to previous entry, signs with HMAC, and marks as complete.
func SealBackup(entry *model.BackupEntry, prevHash string, serverKey []byte) {
	entry.ContentHash = ComputeContentHash(entry.DataJSON)
	entry.PreviousHash = prevHash
	SignBackup(entry, serverKey)
	entry.Immutable = true
	entry.Status = StatusComplete
}

package forensic

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"time"
)

// ValidEvidenceTypes returns the set of valid evidence types.
func ValidEvidenceTypes() []string {
	return []string{
		"log_bundle",
		"memory_dump",
		"disk_image",
		"screenshot",
		"document",
		"pcap",
		"artifact",
	}
}

// ValidCustodyActions returns the set of valid chain of custody actions.
func ValidCustodyActions() []string {
	return []string{
		"collected",
		"transferred",
		"analyzed",
		"stored",
		"exported",
		"verified",
	}
}

// HashFile computes the SHA-256 hash of the file at path.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("opening file: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("reading file: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyEvidence reads the file at StoragePath, computes its SHA-256 hash,
// and compares it to FileHash. Returns an error if they do not match.
func VerifyEvidence(item EvidenceItem) error {
	got, err := HashFile(item.StoragePath)
	if err != nil {
		return fmt.Errorf("hashing evidence file: %w", err)
	}
	if got != item.FileHash {
		return fmt.Errorf("hash mismatch: expected %s, got %s", item.FileHash, got)
	}
	return nil
}

// computeEntryHash produces a deterministic SHA-256 hash for a custody entry.
// The field order and "|" delimiter are part of the on-disk contract: changing
// them invalidates every previously stored custody chain. Timestamp is pinned to
// UTC RFC3339Nano so re-validation is timezone-independent.
func computeEntryHash(evidenceID int64, action, actor string, ts time.Time, previousHash string) string {
	data := fmt.Sprintf("%d|%s|%s|%s|%s", evidenceID, action, actor, ts.UTC().Format(time.RFC3339Nano), previousHash)
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

// NewCustodyEntry creates a new chain of custody entry with a computed hash.
func NewCustodyEntry(evidenceID int64, action, actor, notes string, previousHash string) CustodyEntry {
	now := time.Now().UTC()
	entryHash := computeEntryHash(evidenceID, action, actor, now, previousHash)
	return CustodyEntry{
		EvidenceID:   evidenceID,
		Action:       action,
		Actor:        actor,
		Timestamp:    now,
		Notes:        notes,
		PreviousHash: previousHash,
		EntryHash:    entryHash,
	}
}

// ValidateCustodyChain verifies that each entry's hash links correctly to the
// previous entry. It recomputes each entry's hash and checks the chain.
func ValidateCustodyChain(entries []CustodyEntry) error {
	for i, e := range entries {
		// verify previous hash linkage
		if i == 0 {
			if e.PreviousHash != "" {
				return fmt.Errorf("entry %d: first entry has non-empty previous hash", i)
			}
		} else {
			if e.PreviousHash != entries[i-1].EntryHash {
				return fmt.Errorf("entry %d: previous hash mismatch", i)
			}
		}

		// verify entry hash is correct
		expected := computeEntryHash(e.EvidenceID, e.Action, e.Actor, e.Timestamp, e.PreviousHash)
		if e.EntryHash != expected {
			return fmt.Errorf("entry %d: entry hash mismatch", i)
		}
	}
	return nil
}

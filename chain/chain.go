// Package chain anchors ZDS Core's tamper-evidence-worthy events into an
// immutable, hash-chained, Ed25519-signed ledger (SaintChain). It stores only a
// content HASH of each event — never the underlying data — so the ledger is
// privacy-preserving and SQLite remains the system of record. The ledger is
// tamper-EVIDENT: editing or deleting any anchored record breaks the hash chain,
// and Verify() reports that the chain is broken and where.
//
// Usage: a single process-wide Anchor (Default) is wired at server startup via
// SetDefault; the tamper-evidence seams (auditlog, findings, backups, scan
// integrity, evidence custody) call chain.Default.Append with a content hash.
// When no ledger is configured, Default is a no-op, so callers never branch.
//
// Threat model: a local ledger detects tampering; it is not, by itself, tamper-
// PROOF (an attacker with the data dir AND the signing key could rebuild an
// alternate chain). Protect the chain dir, and for true tamper-proofing anchor
// the chain head externally — see SECURITY-AUDIT.md / the integration plan.
package chain

import (
	"crypto/sha256"

	sc "github.com/saintzeroday/zds-core/internal/ledger/chain"
)

// RecordType categorizes an anchored event. Mirrors SaintChain's record types.
type RecordType = sc.RecordType

const (
	// RecordAudit anchors an audit-log action (who did what).
	RecordAudit = sc.RecordTypeAudit
	// RecordFinding anchors a security finding (creation / state change).
	RecordFinding = sc.RecordTypeFinding
	// RecordBackup anchors an evidence backup or a scan-run Merkle root.
	RecordBackup = sc.RecordTypeBackup
	// RecordCustody anchors a chain-of-custody / evidence-handling event.
	RecordCustody = sc.RecordTypeCustody
)

// Anchor records content hashes of security events into the immutable ledger and
// verifies the chain. Implementations: the embedded SaintChain ledger, and the
// no-op (ledger disabled).
type Anchor interface {
	// Append seals a content hash for recordID into the ledger. org is the tenant
	// scope; ts is the event time (unix seconds, 0 = now). Non-fatal to callers:
	// seams log the error and continue (the ledger is an anchor, not a gate).
	Append(recordID string, rt RecordType, contentHash [32]byte, org string, ts int64) error
	// Verify checks the whole chain. brokenAt is the first broken block height, or
	// -1 when the chain is valid.
	Verify() (valid bool, brokenAt int64, err error)
	// LookupHash returns the content hash anchored for recordID (found=false if the
	// record was never anchored). Used to detect tampering: recompute the hash from
	// the current source record and compare it to what the ledger immutably holds.
	LookupHash(recordID string) (hash [32]byte, found bool, err error)
	// Enabled reports whether a real ledger is wired (false for the no-op).
	Enabled() bool
}

// Default is the process-wide anchor. It is a no-op until SetDefault wires a real
// ledger at startup (mirrors agenthub.Default). Seams call chain.Default.Append.
var Default Anchor = noop{}

// SetDefault installs the process-wide anchor. A nil anchor is ignored.
func SetDefault(a Anchor) {
	if a != nil {
		Default = a
	}
}

// Hash returns the SHA-256 of b — the content hash a seam anchors for a record.
func Hash(b []byte) [32]byte { return sha256.Sum256(b) }

// noop is the disabled anchor: Append is a no-op and Verify always reports valid.
type noop struct{}

func (noop) Append(string, RecordType, [32]byte, string, int64) error { return nil }
func (noop) Verify() (bool, int64, error)                             { return true, -1, nil }
func (noop) LookupHash(string) ([32]byte, bool, error)                { return [32]byte{}, false, nil }
func (noop) Enabled() bool                                            { return false }

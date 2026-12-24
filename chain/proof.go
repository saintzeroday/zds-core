package chain

import (
	"bytes"
	"crypto/ed25519"
	"errors"

	sc "github.com/saintzeroday/zds-core/internal/ledger/chain"
)

// PortableProof is a bounded export of an existing signed SaintChain block.
// Only Core's one-entry blocks are supported. No signing secrets are exported.
type PortableProof struct {
	Block      sc.Block          `json:"block"`
	Inclusion  sc.InclusionProof `json:"inclusion"`
	EntryIndex uint32            `json:"entry_index"`
}

// ProofExporter is an optional local capability; Anchor remains unchanged.
// Remote and disabled anchors deliberately do not implement it.
type ProofExporter interface {
	Anchor
	ExportProof(recordID string) (*PortableProof, error)
}

func (e *embedded) ExportProof(recordID string) (*PortableProof, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	entry, height, err := e.c.GetEntry(recordID)
	if err != nil {
		return nil, err
	}
	b, err := e.c.GetBlock(height)
	if err != nil {
		return nil, err
	}
	if b.Height != height || len(b.Entries) != 1 || b.Entries[0] != *entry {
		return nil, errors.New("unsupported or inconsistent proof block")
	}
	p, err := e.c.GetProof(recordID)
	if err != nil {
		return nil, err
	}
	out := &PortableProof{Block: *b, Inclusion: *p}
	// This checks internal consistency only. The offline consumer MUST supply its
	// own trusted key, never adopt this block's key as trust on first use.
	if err := VerifyPortableProof(out, b.SignerPubKey[:], recordID, entry.OrgID, entry.RecordType, [32]byte(entry.ContentHash)); err != nil {
		return nil, err
	}
	return out, nil
}

// VerifyPortableProof verifies one signed content hash against a caller-pinned
// key. SaintChain does not sign LogEntry metadata: the caller MUST bind identity,
// tenant and event semantics inside contentHash (as pkg/proof does).
// This is not a verification of chain history, freshness, or observation truth.
func VerifyPortableProof(p *PortableProof, trustedKey ed25519.PublicKey, recordID, org string, rt RecordType, contentHash [32]byte) error {
	if p == nil || len(trustedKey) != ed25519.PublicKeySize || recordID == "" || len(recordID) > 256 || org == "" || len(org) > 256 || contentHash == [32]byte{} {
		return errors.New("invalid proof expectations")
	}
	b := &p.Block
	if b.Height == 0 || b.EntryCount != 1 || len(b.Entries) != 1 || p.EntryIndex != 0 || len(b.Signature) != ed25519.SignatureSize {
		return errors.New("unsupported proof block shape")
	}
	if !bytes.Equal(trustedKey, b.SignerPubKey[:]) || !b.VerifyHash() || !b.VerifySignature() || !b.VerifyMerkle() {
		return errors.New("untrusted or invalid signed block")
	}
	e := b.Entries[0]
	if e.RecordID != recordID || e.OrgID != org || e.RecordType != rt || [32]byte(e.ContentHash) != contentHash {
		return errors.New("proof record mismatch")
	}
	// Vendor VerifyInclusionProof indexes Positions without checking its length,
	// and neither binds LeafHash to content nor validates Root. One-entry exports
	// have no siblings/positions; compare the vendor-generated expected proof.
	if len(p.Inclusion.Siblings) != 0 || len(p.Inclusion.Positions) != 0 {
		return errors.New("invalid single-entry inclusion shape")
	}
	want, err := sc.ComputeInclusionProof([][32]byte{contentHash}, contentHash)
	if err != nil || p.Inclusion.LeafHash != want.LeafHash || p.Inclusion.Root != want.Root || !sc.VerifyInclusionProof(&p.Inclusion, [32]byte(b.MerkleRoot)) {
		return errors.New("invalid inclusion proof")
	}
	return nil
}

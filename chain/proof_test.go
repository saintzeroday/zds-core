package chain

import (
	"encoding/json"
	"testing"

	sc "github.com/saintzeroday/zds-core/internal/ledger/chain"
	scrypto "github.com/saintzeroday/zds-core/internal/ledger/crypto"
)

func TestPortableSignedContentBinding(t *testing.T) {
	km := scrypto.NewKeyManager()
	h := Hash([]byte("synthetic lifecycle including tenant and record identity"))
	entry := sc.LogEntry{RecordID: "proof:one", OrgID: "2", RecordType: RecordFinding, ContentHash: scrypto.Hash32(h)}
	block := sc.SealBlock(1, [32]byte{}, []sc.LogEntry{entry}, km)
	inc, err := sc.ComputeInclusionProof([][32]byte{h}, h)
	if err != nil {
		t.Fatal(err)
	}
	p := PortableProof{Block: *block, Inclusion: *inc}
	key := km.VerifyingKey()
	if err := VerifyPortableProof(&p, key, "proof:one", "2", RecordFinding, h); err != nil {
		t.Fatal(err)
	}
	// A different content hash signed by the SAME trusted signer is insufficient,
	// even if unsigned record labels are made to look like the expected record.
	other := Hash([]byte("unrelated lifecycle"))
	entry.ContentHash = scrypto.Hash32(other)
	p.Block = *sc.SealBlock(2, [32]byte(block.BlockHash), []sc.LogEntry{entry}, km)
	inc, err = sc.ComputeInclusionProof([][32]byte{other}, other)
	if err != nil {
		t.Fatal(err)
	}
	p.Inclusion = *inc
	if err := VerifyPortableProof(&p, key, "proof:one", "2", RecordFinding, h); err == nil {
		t.Fatal("unrelated valid block accepted")
	}
	// A genuinely signed malformed count still fails structural validation.
	p.Block.EntryCount = 2
	p.Block.BlockHash = scrypto.Hash32(sc.ComputeBlockHash(p.Block.Height, p.Block.Timestamp, [32]byte(p.Block.PrevBlockHash), [32]byte(p.Block.MerkleRoot), 2))
	p.Block.Signature = km.Sign(p.Block.BlockHash[:])
	if err := VerifyPortableProof(&p, key, "proof:one", "2", RecordFinding, other); err == nil {
		t.Fatal("signed malformed count accepted")
	}
}

func TestPortableExportPresenceAndIsolation(t *testing.T) {
	a, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer a.(interface{ Close() error }).Close()
	p := a.(ProofExporter)
	if got, err := p.ExportProof("missing"); err == nil || got != nil {
		t.Fatal("missing export accepted")
	}
	h := Hash([]byte("synthetic"))
	if err := p.Append("proof:one", RecordFinding, h, "2", 1); err != nil {
		t.Fatal(err)
	}
	one, err := p.ExportProof("proof:one")
	if err != nil {
		t.Fatal(err)
	}
	before, err := json.Marshal(one)
	if err != nil {
		t.Fatal(err)
	}
	one.Block.Entries[0].RecordID = "mutated"
	one.Block.Signature[0] ^= 1
	two, err := p.ExportProof("proof:one")
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(two)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("export aliases ledger data")
	}
	if err := VerifyPortableProof(nil, nil, "", "", RecordFinding, [32]byte{}); err == nil {
		t.Fatal("nil proof accepted")
	}
}

func TestPortableRejectMultiEntryVendorBlock(t *testing.T) {
	// Vendor can produce multi-entry blocks; this Core adapter intentionally
	// refuses them rather than claiming arbitrary vendor proofs are safe.
	c, err := sc.InitChain(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &embedded{c: c}
	defer e.Close()
	for _, id := range []string{"one", "two"} {
		if _, err := c.Append(id, RecordFinding, Hash([]byte(id)), "2", 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.SealBlock(); err != nil {
		t.Fatal(err)
	}
	if p, err := e.ExportProof("one"); err == nil || p != nil {
		t.Fatal("multi-entry block accepted")
	}
}

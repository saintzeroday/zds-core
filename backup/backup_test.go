package backup

import (
	"testing"

	"github.com/saintzeroday/zds-core/model"
)

func TestComputeContentHash_Deterministic(t *testing.T) {
	data := `{"findings":[{"id":1}]}`
	h1 := ComputeContentHash(data)
	h2 := ComputeContentHash(data)

	if h1 != h2 {
		t.Error("ComputeContentHash is not deterministic")
	}
	if len(h1) != 64 {
		t.Errorf("ComputeContentHash len = %d, want 64 hex chars", len(h1))
	}
}

func TestComputeContentHash_DifferentInput(t *testing.T) {
	h1 := ComputeContentHash("alpha")
	h2 := ComputeContentHash("bravo")

	if h1 == h2 {
		t.Error("ComputeContentHash produced same hash for different inputs")
	}
}

func TestSignBackup_VerifySignature(t *testing.T) {
	key := []byte("test-server-key-32-bytes-long!!")
	entry := &model.BackupEntry{
		DataJSON: `{"findings":[]}`,
	}
	entry.ContentHash = ComputeContentHash(entry.DataJSON)
	SignBackup(entry, key)

	if entry.HMACSignature == "" {
		t.Fatal("SignBackup did not set HMACSignature")
	}

	if !VerifySignature(entry, key) {
		t.Error("VerifySignature() = false, want true")
	}
}

func TestVerifySignature_WrongKey(t *testing.T) {
	key := []byte("correct-key")
	entry := &model.BackupEntry{
		DataJSON: `{"data":"test"}`,
	}
	entry.ContentHash = ComputeContentHash(entry.DataJSON)
	SignBackup(entry, key)

	wrongKey := []byte("wrong-key")
	if VerifySignature(entry, wrongKey) {
		t.Error("VerifySignature(wrong key) = true, want false")
	}
}

func TestVerifySignature_TamperedContent(t *testing.T) {
	key := []byte("server-key")
	entry := &model.BackupEntry{
		DataJSON: `{"original":"data"}`,
	}
	entry.ContentHash = ComputeContentHash(entry.DataJSON)
	SignBackup(entry, key)

	// Tamper with content hash.
	entry.ContentHash = ComputeContentHash("tampered")

	if VerifySignature(entry, key) {
		t.Error("VerifySignature(tampered) = true, want false")
	}
}

func TestVerifyChain_Empty(t *testing.T) {
	valid, idx := VerifyChain(nil)
	if !valid {
		t.Error("VerifyChain(nil) = false, want true")
	}
	if idx != -1 {
		t.Errorf("VerifyChain(nil) brokenAt = %d, want -1", idx)
	}
}

func TestVerifyChain_Valid(t *testing.T) {
	key := []byte("chain-key")

	e1 := model.BackupEntry{DataJSON: `{"entry":1}`}
	SealBackup(&e1, "", key)

	e2 := model.BackupEntry{DataJSON: `{"entry":2}`}
	SealBackup(&e2, e1.ContentHash, key)

	e3 := model.BackupEntry{DataJSON: `{"entry":3}`}
	SealBackup(&e3, e2.ContentHash, key)

	valid, idx := VerifyChain([]model.BackupEntry{e1, e2, e3})
	if !valid {
		t.Errorf("VerifyChain(valid chain) = false at %d, want true", idx)
	}
	if idx != -1 {
		t.Errorf("VerifyChain(valid chain) brokenAt = %d, want -1", idx)
	}
}

func TestVerifyChain_BrokenLink(t *testing.T) {
	key := []byte("chain-key")

	e1 := model.BackupEntry{DataJSON: `{"entry":1}`}
	SealBackup(&e1, "", key)

	e2 := model.BackupEntry{DataJSON: `{"entry":2}`}
	SealBackup(&e2, e1.ContentHash, key)

	e3 := model.BackupEntry{DataJSON: `{"entry":3}`}
	SealBackup(&e3, "wrong-previous-hash", key)

	valid, idx := VerifyChain([]model.BackupEntry{e1, e2, e3})
	if valid {
		t.Error("VerifyChain(broken chain) = true, want false")
	}
	if idx != 2 {
		t.Errorf("VerifyChain(broken chain) brokenAt = %d, want 2", idx)
	}
}

func TestSealBackup_SetsAllFields(t *testing.T) {
	key := []byte("seal-key")
	entry := &model.BackupEntry{
		DataJSON: `{"test":"data"}`,
	}
	prevHash := "abc123"

	SealBackup(entry, prevHash, key)

	if entry.ContentHash == "" {
		t.Error("SealBackup did not set ContentHash")
	}
	if entry.PreviousHash != prevHash {
		t.Errorf("SealBackup PreviousHash = %q, want %q", entry.PreviousHash, prevHash)
	}
	if entry.HMACSignature == "" {
		t.Error("SealBackup did not set HMACSignature")
	}
	if !entry.Immutable {
		t.Error("SealBackup Immutable = false, want true")
	}
	if entry.Status != StatusComplete {
		t.Errorf("SealBackup Status = %q, want %q", entry.Status, StatusComplete)
	}
}

func TestSealBackup_FirstInChain(t *testing.T) {
	key := []byte("first-key")
	entry := &model.BackupEntry{
		DataJSON: `{"first":"entry"}`,
	}

	SealBackup(entry, "", key)

	if entry.PreviousHash != "" {
		t.Errorf("SealBackup first entry PreviousHash = %q, want empty", entry.PreviousHash)
	}
	if !VerifySignature(entry, key) {
		t.Error("SealBackup first entry fails signature verification")
	}
}

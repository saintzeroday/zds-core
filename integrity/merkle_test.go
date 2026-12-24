package integrity

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/saintzeroday/zds-core/model"
)

func TestNewMerkleTree_Empty(t *testing.T) {
	tree := NewMerkleTree(nil)
	if tree != nil {
		t.Error("NewMerkleTree(nil) = non-nil, want nil")
	}
	tree = NewMerkleTree([][]byte{})
	if tree != nil {
		t.Error("NewMerkleTree([]) = non-nil, want nil")
	}
}

func TestNewMerkleTree_VariousLeafCounts(t *testing.T) {
	tests := []struct {
		name  string
		count int
	}{
		{"single leaf", 1},
		{"two leaves", 2},
		{"three leaves", 3},
		{"four leaves", 4},
		{"seven leaves", 7},
		{"sixteen leaves", 16},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			leaves := make([][]byte, tc.count)
			for i := range leaves {
				leaves[i] = []byte{byte(i)}
			}

			tree := NewMerkleTree(leaves)
			if tree == nil {
				t.Fatalf("NewMerkleTree(%d leaves) = nil, want non-nil", tc.count)
			}

			root := tree.Root()
			if len(root) != 32 {
				t.Errorf("Root() len = %d, want 32", len(root))
			}
		})
	}
}

func TestMerkleTree_RootDeterministic(t *testing.T) {
	leaves := [][]byte{
		[]byte("alpha"),
		[]byte("bravo"),
		[]byte("charlie"),
	}

	tree1 := NewMerkleTree(leaves)
	tree2 := NewMerkleTree(leaves)

	if !bytes.Equal(tree1.Root(), tree2.Root()) {
		t.Error("Root() is not deterministic across two identical trees")
	}
}

func TestMerkleTree_RootNil(t *testing.T) {
	var tree *MerkleTree
	if tree.Root() != nil {
		t.Error("nil tree Root() = non-nil, want nil")
	}
}

func TestMerkleTree_VerifyAllPositions(t *testing.T) {
	tests := []struct {
		name  string
		count int
	}{
		{"two leaves", 2},
		{"three leaves", 3},
		{"four leaves", 4},
		{"seven leaves", 7},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			leaves := make([][]byte, tc.count)
			for i := range leaves {
				leaves[i] = []byte{byte(i), byte(i + 10)}
			}

			tree := NewMerkleTree(leaves)
			root := tree.Root()

			for i := 0; i < tc.count; i++ {
				proof := tree.Proof(i)
				if !Verify(root, leaves[i], proof, i) {
					t.Errorf("Verify(leaf %d) = false, want true", i)
				}
			}
		})
	}
}

func TestMerkleTree_VerifyRejectsWrongLeaf(t *testing.T) {
	leaves := [][]byte{
		[]byte("one"),
		[]byte("two"),
		[]byte("three"),
	}

	tree := NewMerkleTree(leaves)
	root := tree.Root()
	proof := tree.Proof(0)

	if Verify(root, []byte("wrong"), proof, 0) {
		t.Error("Verify(wrong leaf) = true, want false")
	}
}

func TestVerify_EmptyInputs(t *testing.T) {
	if Verify(nil, []byte("x"), nil, 0) {
		t.Error("Verify(nil root) = true, want false")
	}
	if Verify([]byte("x"), nil, nil, 0) {
		t.Error("Verify(nil leaf) = true, want false")
	}
}

func TestMerkleTree_ProofOutOfRange(t *testing.T) {
	leaves := [][]byte{[]byte("a"), []byte("b")}
	tree := NewMerkleTree(leaves)

	if tree.Proof(-1) != nil {
		t.Error("Proof(-1) = non-nil, want nil")
	}
	if tree.Proof(2) != nil {
		t.Error("Proof(2) = non-nil, want nil")
	}

	var nilTree *MerkleTree
	if nilTree.Proof(0) != nil {
		t.Error("nil tree Proof(0) = non-nil, want nil")
	}
}

func TestHashFinding_Deterministic(t *testing.T) {
	f := model.Finding{
		ID:       1,
		AssetID:  10,
		Scanner:  "nmap",
		Category: "port",
		Title:    "22/tcp ssh",
		Severity: "info",
		CVEID:    "",
		Port:     22,
		Protocol: "tcp",
		State:    "open",
		Evidence: "SSH-2.0-OpenSSH_8.9",
	}

	h1 := HashFinding(f)
	h2 := HashFinding(f)

	if !bytes.Equal(h1, h2) {
		t.Error("HashFinding is not deterministic")
	}

	if len(h1) != 32 {
		t.Errorf("HashFinding len = %d, want 32", len(h1))
	}
}

func TestHashFinding_DifferentFindings(t *testing.T) {
	f1 := model.Finding{ID: 1, Title: "alpha"}
	f2 := model.Finding{ID: 2, Title: "bravo"}

	if bytes.Equal(HashFinding(f1), HashFinding(f2)) {
		t.Error("HashFinding produced same hash for different findings")
	}
}

func TestHashScanRun_Empty(t *testing.T) {
	if HashScanRun(nil) != nil {
		t.Error("HashScanRun(nil) = non-nil, want nil")
	}
	if HashScanRun([]model.Finding{}) != nil {
		t.Error("HashScanRun([]) = non-nil, want nil")
	}
}

func TestHashScanRun_Deterministic(t *testing.T) {
	findings := []model.Finding{
		{ID: 1, Scanner: "nmap", Title: "a"},
		{ID: 2, Scanner: "nmap", Title: "b"},
		{ID: 3, Scanner: "nmap", Title: "c"},
	}

	r1 := HashScanRun(findings)
	r2 := HashScanRun(findings)

	if !bytes.Equal(r1, r2) {
		t.Error("HashScanRun is not deterministic")
	}
}

func TestHashScanRun_OrderIndependent(t *testing.T) {
	// Findings in different order should produce same root because
	// HashScanRun sorts by ID.
	f1 := []model.Finding{
		{ID: 3, Scanner: "nmap", Title: "c"},
		{ID: 1, Scanner: "nmap", Title: "a"},
		{ID: 2, Scanner: "nmap", Title: "b"},
	}
	f2 := []model.Finding{
		{ID: 1, Scanner: "nmap", Title: "a"},
		{ID: 2, Scanner: "nmap", Title: "b"},
		{ID: 3, Scanner: "nmap", Title: "c"},
	}

	r1 := HashScanRun(f1)
	r2 := HashScanRun(f2)

	if !bytes.Equal(r1, r2) {
		t.Error("HashScanRun not order-independent (sorts by ID)")
	}
}

func TestVerifyScanRun_Match(t *testing.T) {
	findings := []model.Finding{
		{ID: 1, Scanner: "nmap", Title: "a"},
		{ID: 2, Scanner: "nmap", Title: "b"},
	}

	root := HashScanRun(findings)
	storedRoot := hex.EncodeToString(root)

	result, err := VerifyScanRun(findings, storedRoot)
	if err != nil {
		t.Fatalf("VerifyScanRun() error: %v", err)
	}
	if !result.Match {
		t.Error("VerifyScanRun() Match = false, want true")
	}
	if result.FindingCount != 2 {
		t.Errorf("VerifyScanRun() FindingCount = %d, want 2", result.FindingCount)
	}
}

func TestVerifyScanRun_Tampered(t *testing.T) {
	findings := []model.Finding{
		{ID: 1, Scanner: "nmap", Title: "a"},
		{ID: 2, Scanner: "nmap", Title: "b"},
	}

	root := HashScanRun(findings)
	storedRoot := hex.EncodeToString(root)

	// Tamper with a finding.
	findings[0].Title = "tampered"

	result, err := VerifyScanRun(findings, storedRoot)
	if err != nil {
		t.Fatalf("VerifyScanRun() error: %v", err)
	}
	if result.Match {
		t.Error("VerifyScanRun() Match = true after tampering, want false")
	}
}

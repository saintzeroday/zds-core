// Package integrity provides scan result integrity verification using Merkle trees.
//
// After a scan completes, findings are hashed into a Merkle tree and the root
// hash is stored in scan_runs.merkle_root. Later verification recomputes the
// tree from the findings and compares against the stored root. Any modification,
// insertion, or deletion of findings will produce a different root hash.
//
// The Merkle tree uses SHA-256 for both leaf and internal node hashing.
// Odd leaf counts are handled by duplicating the last leaf at each level.
package integrity

import (
	"crypto/sha256"
	"encoding/json"
	"sort"

	"github.com/saintzeroday/zds-core/model"
)

// MerkleTree is a simple binary Merkle tree used to verify scan result
// integrity. Leaf hashes are organized into layers; the single root hash
// at the top uniquely represents the entire data set.
type MerkleTree struct {
	leaves [][]byte
	// layers[0] = leaf hashes, layers[len-1] = [root]
	layers [][][]byte
}

// NewMerkleTree builds a Merkle tree from the given leaf data.
// Each leaf is SHA-256 hashed before being placed into the tree.
// If the number of leaves at any level is odd, the last node is
// duplicated so every pair can be hashed together.
// Returns nil if leaves is empty.
func NewMerkleTree(leaves [][]byte) *MerkleTree {
	if len(leaves) == 0 {
		return nil
	}

	t := &MerkleTree{
		leaves: leaves,
	}

	// Hash each leaf to form layer 0.
	layer := make([][]byte, len(leaves))
	for i, leaf := range leaves {
		h := sha256.Sum256(leaf)
		layer[i] = h[:]
	}
	t.layers = append(t.layers, layer)

	// Build successive layers until we reach the root.
	for len(layer) > 1 {
		layer = nextLayer(layer)
		t.layers = append(t.layers, layer)
	}

	return t
}

// nextLayer computes the parent layer by hashing pairs of nodes.
// If the current layer has an odd number of nodes, the last node
// is duplicated.
func nextLayer(current [][]byte) [][]byte {
	if len(current)%2 != 0 {
		current = append(current, current[len(current)-1])
	}

	next := make([][]byte, len(current)/2)
	for i := 0; i < len(current); i += 2 {
		next[i/2] = hashPair(current[i], current[i+1])
	}
	return next
}

// hashPair concatenates left and right then returns SHA-256(left || right).
func hashPair(left, right []byte) []byte {
	combined := make([]byte, 0, len(left)+len(right))
	combined = append(combined, left...)
	combined = append(combined, right...)
	h := sha256.Sum256(combined)
	return h[:]
}

// Root returns the Merkle root hash. Returns nil if the tree is empty.
func (t *MerkleTree) Root() []byte {
	if t == nil || len(t.layers) == 0 {
		return nil
	}
	topLayer := t.layers[len(t.layers)-1]
	if len(topLayer) == 0 {
		return nil
	}
	root := make([]byte, len(topLayer[0]))
	copy(root, topLayer[0])
	return root
}

// Proof returns the Merkle proof (authentication path) for the leaf at
// the given index. Each element in the returned slice is the sibling hash
// needed at that level to reconstruct the root.
// Returns nil if the index is out of range.
func (t *MerkleTree) Proof(index int) [][]byte {
	if t == nil || index < 0 || index >= len(t.leaves) {
		return nil
	}

	var proof [][]byte
	idx := index

	for level := 0; level < len(t.layers)-1; level++ {
		layer := t.layers[level]

		// If the layer has odd length, conceptually duplicate the last node.
		var expanded [][]byte
		if len(layer)%2 != 0 {
			expanded = make([][]byte, len(layer)+1)
			copy(expanded, layer)
			expanded[len(layer)] = layer[len(layer)-1]
		} else {
			expanded = layer
		}

		// Sibling is the node paired with idx.
		if idx%2 == 0 {
			sibling := make([]byte, len(expanded[idx+1]))
			copy(sibling, expanded[idx+1])
			proof = append(proof, sibling)
		} else {
			sibling := make([]byte, len(expanded[idx-1]))
			copy(sibling, expanded[idx-1])
			proof = append(proof, sibling)
		}

		idx /= 2
	}

	return proof
}

// Verify checks whether a given leaf (raw data, not yet hashed) at the
// specified original index can be authenticated against the provided root
// using the Merkle proof.
func Verify(root, leaf []byte, proof [][]byte, index int) bool {
	if len(root) == 0 || len(leaf) == 0 {
		return false
	}

	h := sha256.Sum256(leaf)
	current := h[:]

	idx := index
	for _, sibling := range proof {
		if idx%2 == 0 {
			current = hashPair(current, sibling)
		} else {
			current = hashPair(sibling, current)
		}
		idx /= 2
	}

	if len(current) != len(root) {
		return false
	}
	for i := range current {
		if current[i] != root[i] {
			return false
		}
	}
	return true
}

// HashFinding produces a deterministic SHA-256 hash of a single finding.
// Fields are serialized in a canonical order to ensure reproducibility.
func HashFinding(f model.Finding) []byte {
	canonical := struct {
		ID       int64  `json:"id"`
		AssetID  int64  `json:"asset_id"`
		Scanner  string `json:"scanner"`
		Category string `json:"category"`
		Title    string `json:"title"`
		Severity string `json:"severity"`
		CVEID    string `json:"cve_id"`
		Port     int    `json:"port"`
		Protocol string `json:"protocol"`
		State    string `json:"state"`
		Evidence string `json:"evidence"`
	}{
		ID:       f.ID,
		AssetID:  f.AssetID,
		Scanner:  f.Scanner,
		Category: f.Category,
		Title:    f.Title,
		Severity: f.Severity,
		CVEID:    f.CVEID,
		Port:     f.Port,
		Protocol: f.Protocol,
		State:    f.State,
		Evidence: f.Evidence,
	}
	data, _ := json.Marshal(canonical)
	h := sha256.Sum256(data)
	return h[:]
}

// HashScanRun builds a Merkle tree from a slice of findings and returns
// the root hash. Findings are sorted by ID for deterministic ordering.
func HashScanRun(findings []model.Finding) []byte {
	if len(findings) == 0 {
		return nil
	}

	// Sort by ID for deterministic ordering.
	sort.Slice(findings, func(i, j int) bool {
		return findings[i].ID < findings[j].ID
	})

	leaves := make([][]byte, len(findings))
	for i, f := range findings {
		leaves[i] = HashFinding(f)
	}

	tree := NewMerkleTree(leaves)
	if tree == nil {
		return nil
	}
	return tree.Root()
}

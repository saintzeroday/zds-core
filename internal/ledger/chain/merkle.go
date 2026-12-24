package chain

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/saintzeroday/zds-core/internal/ledger/crypto"
)

// RFC 6962 domain separators.
var (
	leafPrefix = []byte{0x00}
	nodePrefix = []byte{0x01}
)

// hashLeaf computes SHA256(0x00 || data) per RFC 6962.
func hashLeaf(data [32]byte) [32]byte {
	return crypto.SHA256Multi(leafPrefix, data[:])
}

// hashNode computes SHA256(0x01 || left || right) per RFC 6962.
func hashNode(left, right [32]byte) [32]byte {
	return crypto.SHA256Multi(nodePrefix, left[:], right[:])
}

// MerkleRoot computes the Merkle root of the given content hashes.
// Leaves are sorted lexicographically before tree construction.
// If odd, the last leaf is duplicated. If empty, returns the zero hash.
func MerkleRoot(contentHashes [][32]byte) [32]byte {
	if len(contentHashes) == 0 {
		return [32]byte{}
	}

	// Sort leaves lexicographically.
	sorted := make([][32]byte, len(contentHashes))
	copy(sorted, contentHashes)
	slices.SortFunc(sorted, func(a, b [32]byte) int {
		return bytes.Compare(a[:], b[:])
	})

	// Hash all leaves.
	level := make([][32]byte, len(sorted))
	for i, h := range sorted {
		level[i] = hashLeaf(h)
	}

	// Build tree bottom-up.
	for len(level) > 1 {
		if len(level)%2 != 0 {
			level = append(level, level[len(level)-1])
		}
		next := make([][32]byte, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			next[i/2] = hashNode(level[i], level[i+1])
		}
		level = next
	}

	return level[0]
}

// InclusionProof contains the data needed to verify that a leaf is included
// in a Merkle tree with the given root.
type InclusionProof struct {
	LeafHash [32]byte   `json:"leaf_hash"`
	Siblings [][32]byte `json:"siblings"`
	Positions []bool    `json:"positions"` // false = sibling is on the right, true = sibling is on the left
	Root     [32]byte   `json:"root"`
}

// ComputeInclusionProof builds an inclusion proof for the target content hash
// within the given set of content hashes.
func ComputeInclusionProof(contentHashes [][32]byte, target [32]byte) (*InclusionProof, error) {
	if len(contentHashes) == 0 {
		return nil, fmt.Errorf("empty content hashes")
	}

	// Sort leaves lexicographically.
	sorted := make([][32]byte, len(contentHashes))
	copy(sorted, contentHashes)
	slices.SortFunc(sorted, func(a, b [32]byte) int {
		return bytes.Compare(a[:], b[:])
	})

	// Hash all leaves.
	level := make([][32]byte, len(sorted))
	for i, h := range sorted {
		level[i] = hashLeaf(h)
	}

	// Find the target leaf.
	targetLeaf := hashLeaf(target)
	idx := -1
	for i, h := range level {
		if h == targetLeaf {
			idx = i
			break
		}
	}
	if idx == -1 {
		return nil, fmt.Errorf("target not found in content hashes")
	}

	var siblings [][32]byte
	var positions []bool

	currentLevel := level
	currentIdx := idx

	for len(currentLevel) > 1 {
		if len(currentLevel)%2 != 0 {
			currentLevel = append(currentLevel, currentLevel[len(currentLevel)-1])
		}

		if currentIdx%2 == 0 {
			// Sibling is to the right.
			siblings = append(siblings, currentLevel[currentIdx+1])
			positions = append(positions, false)
		} else {
			// Sibling is to the left.
			siblings = append(siblings, currentLevel[currentIdx-1])
			positions = append(positions, true)
		}

		// Build next level.
		next := make([][32]byte, len(currentLevel)/2)
		for i := 0; i < len(currentLevel); i += 2 {
			next[i/2] = hashNode(currentLevel[i], currentLevel[i+1])
		}
		currentLevel = next
		currentIdx /= 2
	}

	return &InclusionProof{
		LeafHash: targetLeaf,
		Siblings: siblings,
		Positions: positions,
		Root:     currentLevel[0],
	}, nil
}

// VerifyInclusionProof recomputes the root from the proof and compares
// it to the expected root.
func VerifyInclusionProof(proof *InclusionProof, expectedRoot [32]byte) bool {
	current := proof.LeafHash
	for i, sibling := range proof.Siblings {
		if proof.Positions[i] {
			// Sibling is on the left.
			current = hashNode(sibling, current)
		} else {
			// Sibling is on the right.
			current = hashNode(current, sibling)
		}
	}
	return current == expectedRoot
}

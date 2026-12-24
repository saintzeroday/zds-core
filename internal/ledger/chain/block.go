package chain

import (
	"crypto/ed25519"
	"encoding/binary"
	"time"

	"github.com/saintzeroday/zds-core/internal/ledger/crypto"
)

// Block represents a sealed block in the chain.
type Block struct {
	Height        uint64       `json:"height"`
	Timestamp     int64        `json:"timestamp"`
	PrevBlockHash crypto.Hash32 `json:"prev_block_hash"`
	MerkleRoot    crypto.Hash32 `json:"merkle_root"`
	EntryCount    uint32       `json:"entry_count"`
	Entries       []LogEntry   `json:"entries"`
	BlockHash     crypto.Hash32 `json:"block_hash"`
	Signature     []byte       `json:"signature"`
	SignerPubKey  crypto.Hash32 `json:"signer_public_key"`
	KeyGeneration uint64       `json:"key_generation"`
}

// ComputeBlockHash computes the canonical block hash using big-endian encoding
// to match Rust's to_be_bytes().
// Hash = SHA256(height_be || timestamp_be || prev_hash || merkle_root || entry_count_be)
func ComputeBlockHash(height uint64, timestamp int64, prevBlockHash, merkleRoot [32]byte, entryCount uint32) [32]byte {
	heightBE := make([]byte, 8)
	binary.BigEndian.PutUint64(heightBE, height)

	tsBE := make([]byte, 8)
	binary.BigEndian.PutUint64(tsBE, uint64(timestamp))

	countBE := make([]byte, 4)
	binary.BigEndian.PutUint32(countBE, entryCount)

	return crypto.SHA256Multi(heightBE, tsBE, prevBlockHash[:], merkleRoot[:], countBE)
}

// ComputeMerkleRoot extracts content hashes from entries and computes the Merkle root.
func ComputeMerkleRoot(entries []LogEntry) [32]byte {
	hashes := make([][32]byte, len(entries))
	for i, e := range entries {
		hashes[i] = [32]byte(e.ContentHash)
	}
	return MerkleRoot(hashes)
}

// VerifyHash recomputes the block hash and compares it to the stored value.
func (b *Block) VerifyHash() bool {
	computed := ComputeBlockHash(b.Height, b.Timestamp, [32]byte(b.PrevBlockHash), [32]byte(b.MerkleRoot), b.EntryCount)
	return computed == [32]byte(b.BlockHash)
}

// VerifyMerkle recomputes the Merkle root from entries and compares it to the stored value.
func (b *Block) VerifyMerkle() bool {
	computed := ComputeMerkleRoot(b.Entries)
	return computed == [32]byte(b.MerkleRoot)
}

// VerifySignature verifies the block's signature over the block hash
// using the signer public key. The SignerPubKey field stores the raw
// 32-byte Ed25519 public key as a Hash32.
func (b *Block) VerifySignature() bool {
	return crypto.VerifySignature(
		ed25519.PublicKey(b.SignerPubKey[:]),
		b.BlockHash[:],
		b.Signature,
	)
}

// NewGenesisBlock creates the genesis block (height 0) with no entries.
func NewGenesisBlock(km *crypto.KeyManager) *Block {
	now := time.Now().Unix()
	var prevHash, merkle [32]byte

	blockHash := ComputeBlockHash(0, now, prevHash, merkle, 0)
	sig := km.Sign(blockHash[:])

	// Store the raw 32-byte Ed25519 public key as Hash32.
	var pubKey crypto.Hash32
	copy(pubKey[:], km.VerifyingKey())

	return &Block{
		Height:        0,
		Timestamp:     now,
		PrevBlockHash: crypto.Hash32(prevHash),
		MerkleRoot:    crypto.Hash32(merkle),
		EntryCount:    0,
		Entries:       nil,
		BlockHash:     crypto.Hash32(blockHash),
		Signature:     sig,
		SignerPubKey:  pubKey,
		KeyGeneration: km.Generation,
	}
}

// SealBlock creates a new block from the given entries.
func SealBlock(height uint64, prevBlockHash [32]byte, entries []LogEntry, km *crypto.KeyManager) *Block {
	now := time.Now().Unix()
	merkle := ComputeMerkleRoot(entries)
	blockHash := ComputeBlockHash(height, now, prevBlockHash, merkle, uint32(len(entries)))
	sig := km.Sign(blockHash[:])

	var pubKey crypto.Hash32
	copy(pubKey[:], km.VerifyingKey())

	return &Block{
		Height:        height,
		Timestamp:     now,
		PrevBlockHash: crypto.Hash32(prevBlockHash),
		MerkleRoot:    crypto.Hash32(merkle),
		EntryCount:    uint32(len(entries)),
		Entries:       entries,
		BlockHash:     crypto.Hash32(blockHash),
		Signature:     sig,
		SignerPubKey:  pubKey,
		KeyGeneration: km.Generation,
	}
}

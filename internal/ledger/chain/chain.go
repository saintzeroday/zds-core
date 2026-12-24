// Package chain is the SaintChain ledger core: an append-only sequence of
// hash-chained, Ed25519-signed, Merkle-rooted blocks of log entries. Each entry
// records a content HASH (never the data) tagged by RecordType (Audit, Finding,
// Backup, Custody). Open or initialize a chain at a data directory, Append entries
// into the pending buffer, SealBlock to commit them into a signed block, and
// Verify to walk the whole chain checking hash links, Merkle roots, and signatures.
// Persistence is delegated to the storage package; crypto to the crypto package.
package chain

import (
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/internal/ledger/crypto"
	"github.com/saintzeroday/zds-core/internal/ledger/storage"
)

// Chain is the main blockchain log validator. All mutating operations are
// protected by a mutex.
type Chain struct {
	mu           sync.Mutex
	storage      *storage.Storage
	keyManager   *crypto.KeyManager
	pending      []LogEntry
	nextSeq      uint64
	tipHeight    uint64
	tipHash      [32]byte
	totalEntries uint64
}

// ChainTip represents the current tip of the chain.
type ChainTip struct {
	Height       uint64   `json:"height"`
	BlockHash    [32]byte `json:"block_hash"`
	Timestamp    int64    `json:"timestamp"`
	TotalEntries uint64   `json:"total_entries"`
}

// VerifyResult represents the outcome of a full chain verification.
type VerifyResult struct {
	Valid         bool    `json:"valid"`
	BlocksChecked uint64  `json:"blocks_checked"`
	BrokenAt      *uint64 `json:"broken_at,omitempty"`
	Error         string  `json:"error,omitempty"`
}

// Meta keys stored in the storage meta bucket.
const (
	metaKeyTipHeight    = "tip_height"
	metaKeyTipHash      = "tip_hash"
	metaKeyTotalEntries = "total_entries"
	metaKeySeed         = "key_seed"
	metaKeyGeneration   = "key_generation"
	metaKeyPendingStart = "pending_start_seq"
)

// InitChain creates a new chain with a genesis block in the given data directory.
func InitChain(dataDir string) (*Chain, error) {
	store, err := storage.OpenStorage(dataDir)
	if err != nil {
		return nil, fmt.Errorf("opening storage: %w", err)
	}

	// Check if already initialized.
	existing, err := store.GetMeta(metaKeyTipHeight)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("checking init state: %w", err)
	}
	if existing != "" {
		store.Close()
		return nil, ErrAlreadyInitialized
	}

	km := crypto.NewKeyManager()
	genesis := NewGenesisBlock(km)

	blockData, err := json.Marshal(genesis)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("marshaling genesis block: %w", err)
	}

	if err := store.PutBlock(0, blockData); err != nil {
		store.Close()
		return nil, fmt.Errorf("persisting genesis block: %w", err)
	}

	tipHash := [32]byte(genesis.BlockHash)

	// Persist metadata.
	if err := store.PutMeta(metaKeyTipHeight, "0"); err != nil {
		store.Close()
		return nil, fmt.Errorf("persisting tip height: %w", err)
	}
	if err := store.PutMeta(metaKeyTipHash, crypto.HexEncode(tipHash)); err != nil {
		store.Close()
		return nil, fmt.Errorf("persisting tip hash: %w", err)
	}
	if err := store.PutMeta(metaKeyTotalEntries, "0"); err != nil {
		store.Close()
		return nil, fmt.Errorf("persisting total entries: %w", err)
	}

	// Persist key seed and generation.
	seed := km.Seed()
	if err := store.PutMeta(metaKeySeed, crypto.HexEncode(seed)); err != nil {
		store.Close()
		return nil, fmt.Errorf("persisting key seed: %w", err)
	}
	if err := store.PutMeta(metaKeyGeneration, strconv.FormatUint(km.Generation, 10)); err != nil {
		store.Close()
		return nil, fmt.Errorf("persisting key generation: %w", err)
	}

	// No pending entries yet — pending start seq is 0.
	if err := store.PutMeta(metaKeyPendingStart, "0"); err != nil {
		store.Close()
		return nil, fmt.Errorf("persisting pending start: %w", err)
	}

	return &Chain{
		storage:    store,
		keyManager: km,
		tipHeight:  0,
		tipHash:    tipHash,
	}, nil
}

// OpenChain opens an existing chain from the given data directory.
func OpenChain(dataDir string) (*Chain, error) {
	store, err := storage.OpenStorage(dataDir)
	if err != nil {
		return nil, fmt.Errorf("opening storage: %w", err)
	}

	// Check if initialized.
	heightStr, err := store.GetMeta(metaKeyTipHeight)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("reading tip height: %w", err)
	}
	if heightStr == "" {
		store.Close()
		return nil, ErrNotInitialized
	}

	tipHeight, err := strconv.ParseUint(heightStr, 10, 64)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("parsing tip height: %w", err)
	}

	tipHashStr, err := store.GetMeta(metaKeyTipHash)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("reading tip hash: %w", err)
	}
	tipHash, err := crypto.HexDecode(tipHashStr)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("parsing tip hash: %w", err)
	}

	totalStr, err := store.GetMeta(metaKeyTotalEntries)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("reading total entries: %w", err)
	}
	totalEntries, err := strconv.ParseUint(totalStr, 10, 64)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("parsing total entries: %w", err)
	}

	// Restore key manager.
	seedStr, err := store.GetMeta(metaKeySeed)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("reading key seed: %w", err)
	}
	seed, err := crypto.HexDecode(seedStr)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("parsing key seed: %w", err)
	}
	genStr, err := store.GetMeta(metaKeyGeneration)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("reading key generation: %w", err)
	}
	generation, err := strconv.ParseUint(genStr, 10, 64)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("parsing key generation: %w", err)
	}

	km := crypto.RestoreKeyManager(seed, generation)

	// Restore pending entries. The pending_start_seq tells us where sealed
	// entries end and pending entries begin.
	pendingStartStr, err := store.GetMeta(metaKeyPendingStart)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("reading pending start: %w", err)
	}
	pendingStart, err := strconv.ParseUint(pendingStartStr, 10, 64)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("parsing pending start: %w", err)
	}

	nextSeq, err := store.GetNextSeq()
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("reading next seq: %w", err)
	}

	// Load pending entries from pendingStart to nextSeq-1.
	var pending []LogEntry
	if nextSeq > pendingStart {
		pendingData, err := store.LoadEntriesFrom(pendingStart)
		if err != nil {
			store.Close()
			return nil, fmt.Errorf("loading pending entries: %w", err)
		}
		for _, data := range pendingData {
			var entry LogEntry
			if err := json.Unmarshal(data, &entry); err != nil {
				store.Close()
				return nil, fmt.Errorf("unmarshaling pending entry: %w", err)
			}
			pending = append(pending, entry)
		}
	}

	return &Chain{
		storage:      store,
		keyManager:   km,
		pending:      pending,
		nextSeq:      nextSeq,
		tipHeight:    tipHeight,
		tipHash:      tipHash,
		totalEntries: totalEntries,
	}, nil
}

// Append adds a new log entry to the pending queue. Returns the assigned
// sequence number.
func (c *Chain) Append(recordID string, recordType RecordType, contentHash [32]byte, orgID string, timestamp int64) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	seq := c.nextSeq
	entry := LogEntry{
		Seq:         seq,
		RecordID:    recordID,
		RecordType:  recordType,
		ContentHash: crypto.Hash32(contentHash),
		OrgID:       orgID,
		Timestamp:   timestamp,
		ReceivedAt:  time.Now().Unix(),
	}

	data, err := json.Marshal(entry)
	if err != nil {
		return 0, fmt.Errorf("marshaling entry: %w", err)
	}

	if err := c.storage.PutEntry(seq, data); err != nil {
		return 0, fmt.Errorf("persisting entry: %w", err)
	}

	c.pending = append(c.pending, entry)
	c.nextSeq++

	return seq, nil
}

// SealBlock seals all pending entries into a new block. Returns the new block height.
func (c *Chain) SealBlock() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.pending) == 0 {
		return 0, ErrNoEntriesToSeal
	}

	newHeight := c.tipHeight + 1
	block := SealBlock(newHeight, c.tipHash, c.pending, c.keyManager)

	blockData, err := json.Marshal(block)
	if err != nil {
		return 0, fmt.Errorf("marshaling block: %w", err)
	}

	if err := c.storage.PutBlock(newHeight, blockData); err != nil {
		return 0, fmt.Errorf("persisting block: %w", err)
	}

	// Index all entries in this block.
	for _, entry := range c.pending {
		if err := c.storage.PutRecordIndex(entry.RecordID, newHeight, entry.Seq); err != nil {
			return 0, fmt.Errorf("indexing entry: %w", err)
		}
		if err := c.storage.PutOrgIndex(entry.OrgID, entry.Seq); err != nil {
			return 0, fmt.Errorf("indexing org entry: %w", err)
		}
	}

	c.totalEntries += uint64(len(c.pending))
	c.tipHeight = newHeight
	c.tipHash = [32]byte(block.BlockHash)

	// Rotate key.
	c.keyManager.Rotate()

	// Persist all metadata.
	if err := c.storage.PutMeta(metaKeyTipHeight, strconv.FormatUint(c.tipHeight, 10)); err != nil {
		return 0, fmt.Errorf("persisting tip height: %w", err)
	}
	if err := c.storage.PutMeta(metaKeyTipHash, crypto.HexEncode(c.tipHash)); err != nil {
		return 0, fmt.Errorf("persisting tip hash: %w", err)
	}
	if err := c.storage.PutMeta(metaKeyTotalEntries, strconv.FormatUint(c.totalEntries, 10)); err != nil {
		return 0, fmt.Errorf("persisting total entries: %w", err)
	}

	// Persist rotated key.
	seed := c.keyManager.Seed()
	if err := c.storage.PutMeta(metaKeySeed, crypto.HexEncode(seed)); err != nil {
		return 0, fmt.Errorf("persisting key seed: %w", err)
	}
	if err := c.storage.PutMeta(metaKeyGeneration, strconv.FormatUint(c.keyManager.Generation, 10)); err != nil {
		return 0, fmt.Errorf("persisting key generation: %w", err)
	}

	// Update pending start to current nextSeq (all previous entries are now sealed).
	if err := c.storage.PutMeta(metaKeyPendingStart, strconv.FormatUint(c.nextSeq, 10)); err != nil {
		return 0, fmt.Errorf("persisting pending start: %w", err)
	}

	// Clear in-memory pending.
	c.pending = nil

	return newHeight, nil
}

// PendingCount returns the number of pending entries awaiting sealing.
func (c *Chain) PendingCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pending)
}

// Verify walks all blocks from genesis to tip and checks linkage, hash,
// Merkle root, and signature integrity.
func (c *Chain) Verify() (*VerifyResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var prevHash [32]byte
	for h := uint64(0); h <= c.tipHeight; h++ {
		blockData, err := c.storage.GetBlock(h)
		if err != nil {
			height := h
			return &VerifyResult{
				Valid:         false,
				BlocksChecked: h,
				BrokenAt:      &height,
				Error:         fmt.Sprintf("block %d: %v", h, err),
			}, nil
		}
		if blockData == nil {
			height := h
			return &VerifyResult{
				Valid:         false,
				BlocksChecked: h,
				BrokenAt:      &height,
				Error:         fmt.Sprintf("block %d: not found", h),
			}, nil
		}

		var block Block
		if err := json.Unmarshal(blockData, &block); err != nil {
			height := h
			return &VerifyResult{
				Valid:         false,
				BlocksChecked: h,
				BrokenAt:      &height,
				Error:         fmt.Sprintf("block %d: invalid json: %v", h, err),
			}, nil
		}

		// Check linkage.
		if h > 0 && [32]byte(block.PrevBlockHash) != prevHash {
			height := h
			return &VerifyResult{
				Valid:         false,
				BlocksChecked: h,
				BrokenAt:      &height,
				Error:         fmt.Sprintf("block %d: prev hash mismatch", h),
			}, nil
		}

		// Check block hash.
		if !block.VerifyHash() {
			height := h
			return &VerifyResult{
				Valid:         false,
				BlocksChecked: h,
				BrokenAt:      &height,
				Error:         fmt.Sprintf("block %d: hash verification failed", h),
			}, nil
		}

		// Check merkle root.
		if !block.VerifyMerkle() {
			height := h
			return &VerifyResult{
				Valid:         false,
				BlocksChecked: h,
				BrokenAt:      &height,
				Error:         fmt.Sprintf("block %d: merkle verification failed", h),
			}, nil
		}

		// Check signature.
		if !block.VerifySignature() {
			height := h
			return &VerifyResult{
				Valid:         false,
				BlocksChecked: h,
				BrokenAt:      &height,
				Error:         fmt.Sprintf("block %d: signature verification failed", h),
			}, nil
		}

		prevHash = [32]byte(block.BlockHash)
	}

	return &VerifyResult{
		Valid:         true,
		BlocksChecked: c.tipHeight + 1,
	}, nil
}

// GetProof returns an inclusion proof for the given record ID.
func (c *Chain) GetProof(recordID string) (*InclusionProof, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	blockHeight, entrySeq, found, err := c.storage.GetRecordIndex(recordID)
	if err != nil {
		return nil, fmt.Errorf("looking up record index: %w", err)
	}
	if !found {
		return nil, fmt.Errorf("%w: %s", ErrRecordNotFound, recordID)
	}

	entryData, err := c.storage.GetEntry(entrySeq)
	if err != nil {
		return nil, fmt.Errorf("reading entry: %w", err)
	}
	if entryData == nil {
		return nil, fmt.Errorf("%w: seq %d", ErrRecordNotFound, entrySeq)
	}

	var entry LogEntry
	if err := json.Unmarshal(entryData, &entry); err != nil {
		return nil, fmt.Errorf("unmarshaling entry: %w", err)
	}

	blockData, err := c.storage.GetBlock(blockHeight)
	if err != nil {
		return nil, fmt.Errorf("%w: height %d", ErrBlockNotFound, blockHeight)
	}
	if blockData == nil {
		return nil, fmt.Errorf("%w: height %d", ErrBlockNotFound, blockHeight)
	}

	var block Block
	if err := json.Unmarshal(blockData, &block); err != nil {
		return nil, fmt.Errorf("unmarshaling block: %w", err)
	}

	hashes := make([][32]byte, len(block.Entries))
	for i, e := range block.Entries {
		hashes[i] = [32]byte(e.ContentHash)
	}

	proof, err := ComputeInclusionProof(hashes, [32]byte(entry.ContentHash))
	if err != nil {
		return nil, fmt.Errorf("computing inclusion proof: %w", err)
	}

	return proof, nil
}

// GetBlock returns the block at the given height.
func (c *Chain) GetBlock(height uint64) (*Block, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	blockData, err := c.storage.GetBlock(height)
	if err != nil {
		return nil, fmt.Errorf("%w: height %d", ErrBlockNotFound, height)
	}
	if blockData == nil {
		return nil, fmt.Errorf("%w: height %d", ErrBlockNotFound, height)
	}

	var block Block
	if err := json.Unmarshal(blockData, &block); err != nil {
		return nil, fmt.Errorf("unmarshaling block: %w", err)
	}

	return &block, nil
}

// GetEntry returns the entry with the given record ID and the block height
// it was sealed into.
func (c *Chain) GetEntry(recordID string) (*LogEntry, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	blockHeight, entrySeq, found, err := c.storage.GetRecordIndex(recordID)
	if err != nil {
		return nil, 0, fmt.Errorf("looking up record index: %w", err)
	}
	if !found {
		return nil, 0, fmt.Errorf("%w: %s", ErrRecordNotFound, recordID)
	}

	entryData, err := c.storage.GetEntry(entrySeq)
	if err != nil {
		return nil, 0, fmt.Errorf("reading entry: %w", err)
	}
	if entryData == nil {
		return nil, 0, fmt.Errorf("%w: seq %d", ErrRecordNotFound, entrySeq)
	}

	var entry LogEntry
	if err := json.Unmarshal(entryData, &entry); err != nil {
		return nil, 0, fmt.Errorf("unmarshaling entry: %w", err)
	}

	return &entry, blockHeight, nil
}

// Latest returns the current chain tip.
func (c *Chain) Latest() ChainTip {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Get the timestamp of the tip block if possible.
	var ts int64
	if blockData, err := c.storage.GetBlock(c.tipHeight); err == nil && blockData != nil {
		var block Block
		if err := json.Unmarshal(blockData, &block); err == nil {
			ts = block.Timestamp
		}
	}

	return ChainTip{
		Height:       c.tipHeight,
		BlockHash:    c.tipHash,
		Timestamp:    ts,
		TotalEntries: c.totalEntries,
	}
}

// KeyGeneration returns the current key generation number.
func (c *Chain) KeyGeneration() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keyManager.Generation
}

// Close closes the underlying storage.
func (c *Chain) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.storage.Close()
}

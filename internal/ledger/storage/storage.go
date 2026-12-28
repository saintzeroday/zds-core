// Package storage is SaintChain's persistence layer: it stores blocks, log
// entries, a record-id index, and chain metadata (tip height/hash, key seed,
// pending-start sequence) in an embedded key-value store under a data directory.
package storage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/bbolt"
	bbolterrors "go.etcd.io/bbolt/errors"
)

var (
	bucketBlocks      = []byte("blocks")
	bucketEntries     = []byte("entries")
	bucketRecordIndex = []byte("record_index")
	bucketOrgIndex    = []byte("org_index")
	bucketMeta        = []byte("meta")
)

// Storage wraps a bbolt database for the SaintChain blockchain log validator.
type Storage struct {
	db *bbolt.DB
}

// OpenStorage opens or creates saintchain.db in dataDir and ensures all
// required buckets exist.
func OpenStorage(dataDir string) (*Storage, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("creating data directory: %w", err)
	}

	dbPath := filepath.Join(dataDir, "saintchain.db")
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: 3 * time.Second})
	if err != nil {
		if errors.Is(err, bbolterrors.ErrTimeout) {
			return nil, fmt.Errorf("opening database: ledger is locked by another process (stop zds-core serve or use --chain-endpoint): %w", err)
		}
		return nil, fmt.Errorf("opening database: %w", err)
	}

	err = db.Update(func(tx *bbolt.Tx) error {
		for _, b := range [][]byte{
			bucketBlocks,
			bucketEntries,
			bucketRecordIndex,
			bucketOrgIndex,
			bucketMeta,
		} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return fmt.Errorf("creating bucket %s: %w", b, err)
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}

	return &Storage{db: db}, nil
}

// Close closes the underlying bbolt database.
func (s *Storage) Close() error {
	return s.db.Close()
}

// BlockRecordIndex represents a record-id -> (blockHeight, entrySeq) index entry.
type BlockRecordIndex struct {
	RecordID string
	OrgID    string
	EntrySeq uint64
}

// BlockCommit bundles a block, its indexes, and updated chain metadata into one
// atomic bbolt write transaction so a crash partway through cannot leave the
// ledger out of sync.
type BlockCommit struct {
	Height    uint64
	BlockData []byte
	Records   []BlockRecordIndex
	Meta      map[string]string
}

// CommitBlock atomically persists the block, record/org indexes, and metadata
// in a single bbolt transaction.
func (s *Storage) CommitBlock(c BlockCommit) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		if err := tx.Bucket(bucketBlocks).Put(uint64Key(c.Height), c.BlockData); err != nil {
			return err
		}
		recBucket := tx.Bucket(bucketRecordIndex)
		orgBucket := tx.Bucket(bucketOrgIndex)
		for _, r := range c.Records {
			val := fmt.Sprintf("%d:%d", c.Height, r.EntrySeq)
			if err := recBucket.Put([]byte(r.RecordID), []byte(val)); err != nil {
				return err
			}
			orgKey := fmt.Sprintf("%s:%016x", r.OrgID, r.EntrySeq)
			if err := orgBucket.Put([]byte(orgKey), uint64Key(r.EntrySeq)); err != nil {
				return err
			}
		}
		metaBucket := tx.Bucket(bucketMeta)
		for k, v := range c.Meta {
			if err := metaBucket.Put([]byte(k), []byte(v)); err != nil {
				return err
			}
		}
		return nil
	})
}

// MaxBlockHeight returns the highest block height stored in bucketBlocks.
func (s *Storage) MaxBlockHeight() (uint64, bool, error) {
	var maxH uint64
	var found bool
	err := s.db.View(func(tx *bbolt.Tx) error {
		k, _ := tx.Bucket(bucketBlocks).Cursor().Last()
		if k == nil || len(k) != 8 {
			return nil
		}
		maxH = binary.BigEndian.Uint64(k)
		found = true
		return nil
	})
	return maxH, found, err
}

// ListRecordIDsByPrefix returns all indexed record IDs beginning with prefix.
func (s *Storage) ListRecordIDsByPrefix(prefix string) ([]string, error) {
	var ids []string
	pref := []byte(prefix)
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(bucketRecordIndex).Cursor()
		for k, _ := c.Seek(pref); k != nil && strings.HasPrefix(string(k), prefix); k, _ = c.Next() {
			ids = append(ids, string(k))
		}
		return nil
	})
	return ids, err
}

// --- Block operations ---

// PutBlock stores JSON-encoded block data at the given height.
func (s *Storage) PutBlock(height uint64, data []byte) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketBlocks).Put(uint64Key(height), data)
	})
}

// GetBlock returns the JSON bytes for a block at the given height,
// or nil if no block exists at that height.
func (s *Storage) GetBlock(height uint64) ([]byte, error) {
	var result []byte
	err := s.db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(bucketBlocks).Get(uint64Key(height))
		if v != nil {
			result = make([]byte, len(v))
			copy(result, v)
		}
		return nil
	})
	return result, err
}

// --- Entry operations ---

// PutEntry stores JSON-encoded log entry data at the given sequence number.
func (s *Storage) PutEntry(seq uint64, data []byte) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketEntries).Put(uint64Key(seq), data)
	})
}

// GetEntry returns the JSON bytes for a log entry at the given sequence,
// or nil if no entry exists at that sequence.
func (s *Storage) GetEntry(seq uint64) ([]byte, error) {
	var result []byte
	err := s.db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(bucketEntries).Get(uint64Key(seq))
		if v != nil {
			result = make([]byte, len(v))
			copy(result, v)
		}
		return nil
	})
	return result, err
}

// GetNextSeq returns the next available sequence number for log entries.
// If the entries bucket is empty it returns 0. Otherwise it returns the
// last key + 1.
func (s *Storage) GetNextSeq() (uint64, error) {
	var next uint64
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(bucketEntries).Cursor()
		k, _ := c.Last()
		if k == nil {
			next = 0
			return nil
		}
		next = binary.BigEndian.Uint64(k) + 1
		return nil
	})
	return next, err
}

// LoadEntriesFrom scans the entries bucket starting at startSeq and returns
// all JSON byte slices from that point forward in key order.
func (s *Storage) LoadEntriesFrom(startSeq uint64) ([][]byte, error) {
	var results [][]byte
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(bucketEntries).Cursor()
		start := uint64Key(startSeq)
		for k, v := c.Seek(start); k != nil; k, v = c.Next() {
			cp := make([]byte, len(v))
			copy(cp, v)
			results = append(results, cp)
		}
		return nil
	})
	return results, err
}

// --- Index operations ---

// PutRecordIndex stores a mapping from record ID to "blockHeight:entrySeq".
func (s *Storage) PutRecordIndex(recordID string, blockHeight, entrySeq uint64) error {
	value := fmt.Sprintf("%d:%d", blockHeight, entrySeq)
	return s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketRecordIndex).Put([]byte(recordID), []byte(value))
	})
}

// GetRecordIndex looks up a record ID and returns its block height and entry
// sequence. If the record is not found, found is false.
func (s *Storage) GetRecordIndex(recordID string) (blockHeight, entrySeq uint64, found bool, err error) {
	err = s.db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(bucketRecordIndex).Get([]byte(recordID))
		if v == nil {
			return nil
		}
		parts := strings.SplitN(string(v), ":", 2)
		if len(parts) != 2 {
			return fmt.Errorf("corrupt record index for %q: %s", recordID, v)
		}
		h, parseErr := strconv.ParseUint(parts[0], 10, 64)
		if parseErr != nil {
			return fmt.Errorf("parsing block height for %q: %w", recordID, parseErr)
		}
		seq, parseErr := strconv.ParseUint(parts[1], 10, 64)
		if parseErr != nil {
			return fmt.Errorf("parsing entry seq for %q: %w", recordID, parseErr)
		}
		blockHeight = h
		entrySeq = seq
		found = true
		return nil
	})
	return blockHeight, entrySeq, found, err
}

// PutOrgIndex stores an org-to-entry mapping as "orgID:seqHex" -> seq bytes.
func (s *Storage) PutOrgIndex(orgID string, entrySeq uint64) error {
	key := fmt.Sprintf("%s:%016x", orgID, entrySeq)
	return s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketOrgIndex).Put([]byte(key), uint64Key(entrySeq))
	})
}

// --- Meta operations ---

// PutMeta stores a string key-value pair in the meta bucket.
func (s *Storage) PutMeta(key, value string) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketMeta).Put([]byte(key), []byte(value))
	})
}

// GetMeta returns the string value for the given meta key, or "" if not found.
func (s *Storage) GetMeta(key string) (string, error) {
	var result string
	err := s.db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(bucketMeta).Get([]byte(key))
		if v != nil {
			result = string(v)
		}
		return nil
	})
	return result, err
}

// uint64Key encodes a uint64 as an 8-byte big-endian slice for bbolt key ordering.
func uint64Key(v uint64) []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, v)
	return buf
}

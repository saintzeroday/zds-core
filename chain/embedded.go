package chain

import (
	"errors"
	"fmt"
	"os"
	"sync"

	sc "github.com/saintzeroday/zds-core/internal/ledger/chain"
)

// embedded is an in-process SaintChain ledger stored at a local data dir. It
// keeps ZDS Core a single binary (no external service). Each Append is sealed
// immediately into its own block so every anchored record is durable and
// verifiable right away — fine for the audit/finding/backup/custody event volume.
type embedded struct {
	mu sync.Mutex
	c  *sc.Chain
}

// Open opens the embedded ledger at dir, initializing genesis on first use. The
// dir is locked to 0700. Embedded mode catches accidental corruption and simple
// edits; for full tamper-proofing against local file access, pin the genesis
// public key with ZDS_CHAIN_ROOT_PUBKEY and anchor checkpoints off-host or run
// a separate remote SaintChain daemon (--chain-endpoint).
func Open(dir string) (Anchor, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating chain dir %s: %w", dir, err)
	}
	c, err := sc.OpenChain(dir)
	if errors.Is(err, sc.ErrNotInitialized) {
		c, err = sc.InitChain(dir)
		if err != nil {
			return nil, fmt.Errorf("initializing chain at %s: %w", dir, err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("opening chain at %s: %w", dir, err)
	}
	return &embedded{c: c}, nil
}

// Append buffers the record and seals it into its own block immediately.
func (e *embedded) Append(recordID string, rt RecordType, h [32]byte, org string, ts int64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, err := e.c.Append(recordID, rt, h, org, ts); err != nil {
		return err
	}
	// Seal immediately so the record is in a signed, verifiable block.
	if _, err := e.c.SealBlock(); err != nil && !errors.Is(err, sc.ErrNoEntriesToSeal) {
		return err
	}
	return nil
}

// Verify checks the local ledger's hash chain + signatures.
func (e *embedded) Verify() (bool, int64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	res, err := e.c.Verify()
	if err != nil {
		return false, -1, err
	}
	brokenAt := int64(-1)
	if res.BrokenAt != nil {
		brokenAt = int64(*res.BrokenAt)
	}
	return res.Valid, brokenAt, nil
}

// LookupHash returns the hash anchored for recordID from local storage.
func (e *embedded) LookupHash(recordID string) ([32]byte, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	entry, _, err := e.c.GetEntry(recordID)
	if errors.Is(err, sc.ErrRecordNotFound) {
		return [32]byte{}, false, nil
	}
	if err != nil {
		return [32]byte{}, false, err
	}
	return [32]byte(entry.ContentHash), true, nil
}

// Enabled reports the embedded ledger is active.
func (e *embedded) Enabled() bool { return true }

// ListRecordIDs returns all record IDs in the local ledger starting with prefix.
func (e *embedded) ListRecordIDs(prefix string) ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.c.ListRecordIDsByPrefix(prefix)
}

// Close closes the underlying ledger storage.
func (e *embedded) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.c.Close()
}

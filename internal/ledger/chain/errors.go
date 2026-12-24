package chain

import "errors"

var (
	// ErrNotInitialized indicates the chain has not been initialized yet.
	ErrNotInitialized = errors.New("chain not initialized (run `saintchain init` first)")

	// ErrAlreadyInitialized indicates the chain has already been initialized.
	ErrAlreadyInitialized = errors.New("chain already initialized")

	// ErrRecordNotFound indicates a record was not found in the chain.
	ErrRecordNotFound = errors.New("record not found")

	// ErrBlockNotFound indicates a block was not found at the given height.
	ErrBlockNotFound = errors.New("block not found")

	// ErrVerificationFailed indicates chain verification failed.
	ErrVerificationFailed = errors.New("verification failed")

	// ErrNoEntriesToSeal indicates there are no pending entries to seal into a block.
	ErrNoEntriesToSeal = errors.New("no pending entries to seal")
)

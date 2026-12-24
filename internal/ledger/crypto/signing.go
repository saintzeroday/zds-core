// Package crypto provides SaintChain's cryptographic primitives: SHA-256 hashing
// and Merkle helpers, plus Ed25519 signing through a KeyManager (forward-secure
// key rotation by seed derivation). Hashes are 32-byte values rendered as hex at
// the API boundary.
package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
)

// KeyManager holds an Ed25519 private key and tracks key rotation generation.
type KeyManager struct {
	privateKey ed25519.PrivateKey
	Generation uint64
}

// NewKeyManager generates a random Ed25519 key pair with generation 0.
func NewKeyManager() *KeyManager {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return &KeyManager{
		privateKey: priv,
		Generation: 0,
	}
}

// RestoreKeyManager restores a KeyManager from a 32-byte seed and generation.
func RestoreKeyManager(seed [32]byte, generation uint64) *KeyManager {
	priv := ed25519.NewKeyFromSeed(seed[:])
	return &KeyManager{
		privateKey: priv,
		Generation: generation,
	}
}

// Sign signs the message with the private key and returns the signature.
func (km *KeyManager) Sign(message []byte) []byte {
	return ed25519.Sign(km.privateKey, message)
}

// VerifyingKey returns the Ed25519 public key derived from the private key.
func (km *KeyManager) VerifyingKey() ed25519.PublicKey {
	return km.privateKey.Public().(ed25519.PublicKey)
}

// Seed returns the 32-byte seed from which the private key can be restored.
func (km *KeyManager) Seed() [32]byte {
	var out [32]byte
	copy(out[:], km.privateKey.Seed())
	return out
}

// Rotate derives a new key from SHA-256 of the current seed, increments
// generation, and makes a best-effort attempt to zero the old seed bytes.
func (km *KeyManager) Rotate() {
	oldSeed := km.privateKey.Seed()
	newSeed := sha256.Sum256(oldSeed)

	// Best-effort zero old private key bytes before replacing.
	for i := range km.privateKey {
		km.privateKey[i] = 0
	}

	km.privateKey = ed25519.NewKeyFromSeed(newSeed[:])
	km.Generation++
}

// VerifySignature verifies an Ed25519 signature. It returns false on
// wrong-length inputs or if verification fails, and never panics.
func VerifySignature(publicKey ed25519.PublicKey, message, signature []byte) bool {
	if len(publicKey) != ed25519.PublicKeySize {
		return false
	}
	if len(signature) != ed25519.SignatureSize {
		return false
	}
	defer func() { recover() }()
	return ed25519.Verify(publicKey, message, signature)
}

// Zeroize makes a best-effort attempt to zero all private key bytes.
func (km *KeyManager) Zeroize() {
	for i := range km.privateKey {
		km.privateKey[i] = 0
	}
}

package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// Hash32 is a 32-byte hash that marshals to/from hex strings in JSON,
// providing compatibility with the Rust validator which returns hex.
type Hash32 [32]byte

// MarshalJSON encodes Hash32 as a quoted hex string.
func (h Hash32) MarshalJSON() ([]byte, error) {
	return json.Marshal(HexEncode(h))
}

// UnmarshalJSON decodes a quoted hex string into Hash32.
func (h *Hash32) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("hash32: expected hex string: %w", err)
	}
	decoded, err := HexDecode(s)
	if err != nil {
		return fmt.Errorf("hash32: %w", err)
	}
	*h = decoded
	return nil
}

// SHA256 returns the SHA-256 digest of data.
func SHA256(data []byte) [32]byte {
	return sha256.Sum256(data)
}

// SHA256Multi returns the SHA-256 digest of all parts concatenated.
func SHA256Multi(parts ...[]byte) [32]byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// HexEncode returns the lowercase hex encoding of a 32-byte hash.
func HexEncode(hash [32]byte) string {
	return hex.EncodeToString(hash[:])
}

// HexDecode decodes a hex string into a 32-byte array.
// It returns an error if the string is not exactly 64 hex characters.
func HexDecode(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 64 {
		return out, fmt.Errorf("hex string must be 64 characters, got %d", len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("invalid hex: %w", err)
	}
	copy(out[:], b)
	return out, nil
}

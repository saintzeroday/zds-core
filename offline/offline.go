// Package offline builds and verifies signed evidence bundles for air-gapped or
// offline ZDS deployments — vuln data, threat intel, detection rules, and update
// binaries packaged with integrity and authenticity guarantees.
//
// Trust model: each file is hashed (SHA-256) into a BundleItem; the manifest of
// all items is then Ed25519-signed as a whole (SignBundle). The signature covers
// the exact manifest bytes, so VerifyBundle must check the signature against the
// raw json.RawMessage BEFORE unmarshaling, and VerifyItem re-hashes each file to
// confirm it matches the manifest. Verifying the signature alone is not enough —
// you must also VerifyItem every file, or a tampered payload with an intact
// manifest would pass.
//
// Entry points: CreateManifest, SignBundle, VerifyBundle, VerifyItem, HashFile.
// Manifest files are written 0o600 (may contain sensitive inventory).
//
// Where to look if it breaks: signature mismatches → SignBundle/VerifyBundle
// (manifest must round-trip byte-identically); hash mismatches → HashFile/VerifyItem.
package offline

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

// BundleManifest describes the contents of an offline bundle.
type BundleManifest struct {
	Version     string       `json:"version"`
	CreatedAt   time.Time    `json:"created_at"`
	CreatedBy   string       `json:"created_by"`
	Description string       `json:"description"`
	Contents    []BundleItem `json:"contents"`
	TotalSize   int64        `json:"total_size"`
}

// BundleItem describes a single item in the bundle.
type BundleItem struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	Metadata string `json:"metadata"`
}

// SignedBundle wraps a bundle manifest with Ed25519 signature.
type SignedBundle struct {
	Manifest  json.RawMessage `json:"manifest"`
	Signature string          `json:"signature"`
}

// ExportConfig controls what goes into a bundle.
type ExportConfig struct {
	IncludeVulnData       bool               `json:"include_vuln_data"`
	IncludeThreatIntel    bool               `json:"include_threat_intel"`
	IncludeDetectionRules bool               `json:"include_detection_rules"`
	IncludeUpdateBinary   bool               `json:"include_update_binary"`
	OutputPath            string             `json:"output_path"`
	SigningKey            ed25519.PrivateKey `json:"-"`
}

// ImportResult describes what was imported from a bundle.
type ImportResult struct {
	ItemsProcessed int      `json:"items_processed"`
	ItemsSkipped   int      `json:"items_skipped"`
	Errors         []string `json:"errors"`
	AppliedTypes   []string `json:"applied_types"`
}

// ValidBundleItemTypes returns all valid bundle item types.
func ValidBundleItemTypes() []string {
	return []string{"vuln_data", "threat_intel", "detection_rules", "update_binary", "config"}
}

// CreateManifest builds a BundleManifest from the given items.
func CreateManifest(items []BundleItem, createdBy, description string) BundleManifest {
	var total int64
	for _, item := range items {
		total += item.Size
	}
	return BundleManifest{
		Version:     "1.0",
		CreatedAt:   time.Now().UTC(),
		CreatedBy:   createdBy,
		Description: description,
		Contents:    items,
		TotalSize:   total,
	}
}

// SignBundle signs a manifest with an Ed25519 private key.
func SignBundle(manifest BundleManifest, privateKey ed25519.PrivateKey) (*SignedBundle, error) {
	data, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal manifest: %w", err)
	}
	sig := ed25519.Sign(privateKey, data)
	return &SignedBundle{
		Manifest:  json.RawMessage(data),
		Signature: hex.EncodeToString(sig),
	}, nil
}

// VerifyBundle verifies a signed bundle and returns the manifest if valid.
func VerifyBundle(signed SignedBundle, publicKey ed25519.PublicKey) (*BundleManifest, error) {
	sig, err := hex.DecodeString(signed.Signature)
	if err != nil {
		return nil, fmt.Errorf("invalid signature encoding: %w", err)
	}
	if !ed25519.Verify(publicKey, signed.Manifest, sig) {
		return nil, fmt.Errorf("signature verification failed")
	}
	var m BundleManifest
	if err := json.Unmarshal(signed.Manifest, &m); err != nil {
		return nil, fmt.Errorf("failed to unmarshal manifest: %w", err)
	}
	return &m, nil
}

// VerifyItem checks that the file at path matches the expected SHA-256 hash.
func VerifyItem(path string, expectedHash string) error {
	hash, _, err := HashFile(path)
	if err != nil {
		return err
	}
	if hash != expectedHash {
		return fmt.Errorf("hash mismatch: got %s, want %s", hash, expectedHash)
	}
	return nil
}

// WriteManifestFile writes a BundleManifest as JSON to the given path.
func WriteManifestFile(manifest BundleManifest, path string) error {
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal manifest: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("failed to write manifest file: %w", err)
	}
	return nil
}

// ReadManifestFile reads a BundleManifest from a JSON file.
func ReadManifestFile(path string) (*BundleManifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read manifest file: %w", err)
	}
	var m BundleManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("failed to unmarshal manifest: %w", err)
	}
	return &m, nil
}

// HashFile returns the hex-encoded SHA-256 hash and size of the file at path.
func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("failed to open file: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, fmt.Errorf("failed to hash file: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

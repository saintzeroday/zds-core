// Package update implements secure self-update of the ZDS Core binary via
// Ed25519-signed release manifests.
//
// Trust flows from a single embedded public key: a release is described by a
// Manifest (version, SHA-256 of the binary, URL, changelog) wrapped in a
// SignedManifest. VerifyManifest/CheckUpdate reject any manifest whose Ed25519
// signature does not verify against the public key, so an attacker cannot point
// the updater at a substituted binary without the private signing key. The
// downloaded binary is then matched against the manifest's SHA-256
// (VerifyBinary / ApplyUpdate) before it is installed.
//
// ApplyUpdate swaps the binary atomically (temp file in the target dir, then
// rename), preserving the old one at backupPath so RollbackUpdate can restore it.
// CompareVersions does the major.minor.patch ordering that decides
// UpdateAvailable.
//
// Where to look if it breaks: "signature verification failed" means the manifest
// was signed with a different key than the one passed in; "hash mismatch" means
// the binary bytes don't match the (verified) manifest — a corrupt or wrong
// download, not a signing problem.
package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Manifest describes an available update.
type Manifest struct {
	Version     string `json:"version"`
	ReleaseDate string `json:"release_date"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	URL         string `json:"url"`
	Changelog   string `json:"changelog"`
	MinVersion  string `json:"min_version"`
}

// SignedManifest wraps a manifest with Ed25519 signature.
type SignedManifest struct {
	Manifest  json.RawMessage `json:"manifest"`
	Signature string          `json:"signature"` // hex-encoded
}

// UpdateResult from checking for updates.
type UpdateResult struct {
	CurrentVersion   string
	AvailableVersion string
	UpdateAvailable  bool
	Changelog        string
}

// GenerateKeyPair creates a new Ed25519 key pair for signing manifests.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generating ed25519 key pair: %w", err)
	}
	return pub, priv, nil
}

// SignManifest signs a manifest with an Ed25519 private key.
func SignManifest(m Manifest, priv ed25519.PrivateKey) (*SignedManifest, error) {
	data, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshaling manifest: %w", err)
	}
	sig := ed25519.Sign(priv, data)
	return &SignedManifest{
		Manifest:  json.RawMessage(data),
		Signature: hex.EncodeToString(sig),
	}, nil
}

// VerifyManifest verifies a signed manifest and returns the parsed manifest.
func VerifyManifest(s SignedManifest, pub ed25519.PublicKey) (*Manifest, error) {
	sig, err := hex.DecodeString(s.Signature)
	if err != nil {
		return nil, fmt.Errorf("decoding signature: %w", err)
	}
	if !ed25519.Verify(pub, []byte(s.Manifest), sig) {
		return nil, fmt.Errorf("signature verification failed")
	}
	var m Manifest
	if err := json.Unmarshal([]byte(s.Manifest), &m); err != nil {
		return nil, fmt.Errorf("unmarshaling manifest: %w", err)
	}
	return &m, nil
}

// CompareVersions compares two semver strings (major.minor.patch).
// Returns -1 if a < b, 0 if a == b, 1 if a > b.
func CompareVersions(a, b string) int {
	ap := parseVersion(a)
	bp := parseVersion(b)
	for i := 0; i < 3; i++ {
		if ap[i] < bp[i] {
			return -1
		}
		if ap[i] > bp[i] {
			return 1
		}
	}
	return 0
}

func parseVersion(v string) [3]int {
	var parts [3]int
	segs := strings.SplitN(v, ".", 3)
	for i := 0; i < len(segs) && i < 3; i++ {
		n, _ := strconv.Atoi(segs[i])
		parts[i] = n
	}
	return parts
}

// CheckUpdate verifies a signed manifest and determines if an update is available.
func CheckUpdate(currentVersion string, s SignedManifest, pub ed25519.PublicKey) (*UpdateResult, error) {
	m, err := VerifyManifest(s, pub)
	if err != nil {
		return nil, fmt.Errorf("verifying manifest: %w", err)
	}
	return &UpdateResult{
		CurrentVersion:   currentVersion,
		AvailableVersion: m.Version,
		UpdateAvailable:  CompareVersions(currentVersion, m.Version) < 0,
		Changelog:        m.Changelog,
	}, nil
}

// VerifyBinary checks that a file on disk matches the expected SHA-256 hash.
func VerifyBinary(path string, expectedSHA256 string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("opening binary: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("reading binary: %w", err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != expectedSHA256 {
		return fmt.Errorf("hash mismatch: got %s, want %s", got, expectedSHA256)
	}
	return nil
}

// ApplyUpdate writes a new binary, backing up the current one.
// It verifies the SHA-256 hash of newBinary before writing.
func ApplyUpdate(binaryPath, backupPath string, newBinary []byte, expectedSHA256 string) error {
	h := sha256.Sum256(newBinary)
	got := hex.EncodeToString(h[:])
	if got != expectedSHA256 {
		return fmt.Errorf("hash mismatch: got %s, want %s", got, expectedSHA256)
	}

	dir := filepath.Dir(binaryPath)
	tmp, err := os.CreateTemp(dir, "zds-update-*")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := tmp.Name()

	if _, err := tmp.Write(newBinary); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("writing temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("closing temp file: %w", err)
	}

	if err := os.Chmod(tmpPath, 0755); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("setting permissions: %w", err)
	}

	if err := os.Rename(binaryPath, backupPath); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("backing up current binary: %w", err)
	}

	if err := os.Rename(tmpPath, binaryPath); err != nil {
		// attempt to restore backup
		os.Rename(backupPath, binaryPath)
		return fmt.Errorf("installing new binary: %w", err)
	}

	return nil
}

// RollbackUpdate restores the backup binary to the original path.
func RollbackUpdate(binaryPath, backupPath string) error {
	if err := os.Rename(backupPath, binaryPath); err != nil {
		return fmt.Errorf("restoring backup: %w", err)
	}
	return nil
}

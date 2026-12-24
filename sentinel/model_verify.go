package sentinel

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ModelArtifactEntry describes one pinned local model artifact in a CoSAI-style
// supply-chain integrity manifest.
type ModelArtifactEntry struct {
	Filename string `json:"filename"`
	SHA256   string `json:"sha256"`
	Bytes    int64  `json:"bytes,omitempty"`
}

// ModelManifest is a pinned SHA256 registry of authorized local Sentinel models.
type ModelManifest struct {
	Models []ModelArtifactEntry `json:"models"`
}

// VerifyModelArtifact streams modelPath and verifies its SHA256 matches
// expectedSHA256 using constant-time comparison before inference starts.
func VerifyModelArtifact(modelPath, expectedSHA256 string) error {
	want := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(want) != 64 {
		return fmt.Errorf("invalid expected model sha256 length")
	}
	f, err := os.Open(modelPath)
	if err != nil {
		return fmt.Errorf("open model artifact: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash model artifact: %w", err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("model artifact integrity mismatch: got %s want %s", got, want)
	}
	return nil
}

// VerifyModelFromManifest verifies modelPath against a pinned manifest.json in
// the same directory (or explicit manifestPath) and returns its verified SHA256.
func VerifyModelFromManifest(manifestPath, modelPath string) (string, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return "", fmt.Errorf("read model manifest: %w", err)
	}
	var manifest ModelManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return "", fmt.Errorf("parse model manifest: %w", err)
	}
	base := filepath.Base(modelPath)
	for _, entry := range manifest.Models {
		if entry.Filename == base {
			if err := VerifyModelArtifact(modelPath, entry.SHA256); err != nil {
				return "", err
			}
			return strings.ToLower(strings.TrimSpace(entry.SHA256)), nil
		}
	}
	return "", fmt.Errorf("model %q not pinned in manifest", base)
}

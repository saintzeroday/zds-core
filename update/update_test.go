package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateKeyPair(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Errorf("public key length = %d, want %d", len(pub), ed25519.PublicKeySize)
	}
	if len(priv) != ed25519.PrivateKeySize {
		t.Errorf("private key length = %d, want %d", len(priv), ed25519.PrivateKeySize)
	}
}

func TestSignVerifyManifest(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}

	m := Manifest{
		Version:     "2.1.0",
		ReleaseDate: "2026-03-20",
		SHA256:      "abcd1234",
		Size:        1024,
		URL:         "https://example.com/zds-core-2.1.0",
		Changelog:   "bug fixes",
		MinVersion:  "2.0.0",
	}

	signed, err := SignManifest(m, priv)
	if err != nil {
		t.Fatalf("SignManifest() error = %v", err)
	}

	got, err := VerifyManifest(*signed, pub)
	if err != nil {
		t.Fatalf("VerifyManifest() error = %v", err)
	}

	if got.Version != m.Version {
		t.Errorf("Version = %q, want %q", got.Version, m.Version)
	}
	if got.Changelog != m.Changelog {
		t.Errorf("Changelog = %q, want %q", got.Changelog, m.Changelog)
	}
}

func TestVerifyManifestTampered(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}

	m := Manifest{Version: "2.1.0", Changelog: "original"}
	signed, err := SignManifest(m, priv)
	if err != nil {
		t.Fatalf("SignManifest() error = %v", err)
	}

	// tamper with manifest bytes
	tampered := Manifest{Version: "2.1.0", Changelog: "tampered"}
	tamperedBytes, _ := json.Marshal(tampered)
	signed.Manifest = json.RawMessage(tamperedBytes)

	_, err = VerifyManifest(*signed, pub)
	if err == nil {
		t.Error("VerifyManifest() with tampered manifest should return error")
	}
}

func TestVerifyManifestBadSignature(t *testing.T) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}
	wrongPub, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}

	m := Manifest{Version: "2.1.0"}
	signed, err := SignManifest(m, priv)
	if err != nil {
		t.Fatalf("SignManifest() error = %v", err)
	}

	_, err = VerifyManifest(*signed, wrongPub)
	if err == nil {
		t.Error("VerifyManifest() with wrong key should return error")
	}
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want int
	}{
		{"major less", "1.0.0", "2.0.0", -1},
		{"minor greater", "1.1.0", "1.0.0", 1},
		{"equal", "1.0.0", "1.0.0", 0},
		{"patch less", "1.0.0", "1.0.1", -1},
		{"multi digit", "1.10.0", "1.9.0", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CompareVersions(tt.a, tt.b)
			if got != tt.want {
				t.Errorf("CompareVersions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

func TestCheckUpdate(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}

	m := Manifest{Version: "2.1.0", Changelog: "new features"}
	signed, err := SignManifest(m, priv)
	if err != nil {
		t.Fatalf("SignManifest() error = %v", err)
	}

	t.Run("newer available", func(t *testing.T) {
		result, err := CheckUpdate("2.0.0", *signed, pub)
		if err != nil {
			t.Fatalf("CheckUpdate() error = %v", err)
		}
		if !result.UpdateAvailable {
			t.Error("UpdateAvailable = false, want true")
		}
		if result.AvailableVersion != "2.1.0" {
			t.Errorf("AvailableVersion = %q, want %q", result.AvailableVersion, "2.1.0")
		}
	})

	t.Run("same version", func(t *testing.T) {
		result, err := CheckUpdate("2.1.0", *signed, pub)
		if err != nil {
			t.Fatalf("CheckUpdate() error = %v", err)
		}
		if result.UpdateAvailable {
			t.Error("UpdateAvailable = true, want false")
		}
	})
}

func TestVerifyBinary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "binary")
	content := []byte("fake binary content")

	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatalf("writing test file: %v", err)
	}

	h := sha256.Sum256(content)
	correctHash := hex.EncodeToString(h[:])

	t.Run("correct hash", func(t *testing.T) {
		if err := VerifyBinary(path, correctHash); err != nil {
			t.Errorf("VerifyBinary() error = %v", err)
		}
	})

	t.Run("wrong hash", func(t *testing.T) {
		err := VerifyBinary(path, "0000000000000000000000000000000000000000000000000000000000000000")
		if err == nil {
			t.Error("VerifyBinary() with wrong hash should return error")
		}
	})
}

func TestApplyAndRollback(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "zds-core")
	backupPath := filepath.Join(dir, "zds-core.bak")

	originalContent := []byte("original binary v2.0.0")
	if err := os.WriteFile(binaryPath, originalContent, 0755); err != nil {
		t.Fatalf("writing original binary: %v", err)
	}

	newContent := []byte("new binary v2.1.0")
	h := sha256.Sum256(newContent)
	newHash := hex.EncodeToString(h[:])

	// apply
	if err := ApplyUpdate(binaryPath, backupPath, newContent, newHash); err != nil {
		t.Fatalf("ApplyUpdate() error = %v", err)
	}

	// verify new binary is in place
	got, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatalf("reading updated binary: %v", err)
	}
	if string(got) != string(newContent) {
		t.Errorf("updated binary content = %q, want %q", got, newContent)
	}

	// verify backup exists
	backup, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("reading backup: %v", err)
	}
	if string(backup) != string(originalContent) {
		t.Errorf("backup content = %q, want %q", backup, originalContent)
	}

	// rollback
	if err := RollbackUpdate(binaryPath, backupPath); err != nil {
		t.Fatalf("RollbackUpdate() error = %v", err)
	}

	restored, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatalf("reading restored binary: %v", err)
	}
	if string(restored) != string(originalContent) {
		t.Errorf("restored binary content = %q, want %q", restored, originalContent)
	}
}

func TestApplyUpdateBadHash(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "zds-core")
	backupPath := filepath.Join(dir, "zds-core.bak")

	if err := os.WriteFile(binaryPath, []byte("original"), 0755); err != nil {
		t.Fatalf("writing binary: %v", err)
	}

	newContent := []byte("new binary")
	wrongHash := "0000000000000000000000000000000000000000000000000000000000000000"

	err := ApplyUpdate(binaryPath, backupPath, newContent, wrongHash)
	if err == nil {
		t.Error("ApplyUpdate() with wrong hash should return error")
	}

	// original should still be in place
	got, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatalf("reading binary after failed update: %v", err)
	}
	if string(got) != "original" {
		t.Errorf("binary after failed update = %q, want %q", got, "original")
	}
}

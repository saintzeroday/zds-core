package offline

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func generateTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}
	return pub, priv
}

func testItems() []BundleItem {
	return []BundleItem{
		{Name: "kev.json", Type: "vuln_data", SHA256: "abc123", Size: 1024},
		{Name: "iocs.json", Type: "threat_intel", SHA256: "def456", Size: 2048},
	}
}

func TestCreateManifest(t *testing.T) {
	items := testItems()
	m := CreateManifest(items, "testhost", "test bundle")

	if m.Version != "1.0" {
		t.Errorf("CreateManifest().Version = %q, want %q", m.Version, "1.0")
	}
	if m.CreatedBy != "testhost" {
		t.Errorf("CreateManifest().CreatedBy = %q, want %q", m.CreatedBy, "testhost")
	}
	if m.Description != "test bundle" {
		t.Errorf("CreateManifest().Description = %q, want %q", m.Description, "test bundle")
	}
	if len(m.Contents) != 2 {
		t.Errorf("CreateManifest().Contents length = %d, want 2", len(m.Contents))
	}
	if m.TotalSize != 3072 {
		t.Errorf("CreateManifest().TotalSize = %d, want 3072", m.TotalSize)
	}
	if m.CreatedAt.IsZero() {
		t.Error("CreateManifest().CreatedAt is zero")
	}
}

func TestSignVerifyBundle(t *testing.T) {
	pub, priv := generateTestKey(t)
	m := CreateManifest(testItems(), "host", "test")

	signed, err := SignBundle(m, priv)
	if err != nil {
		t.Fatalf("SignBundle() error: %v", err)
	}
	if signed.Signature == "" {
		t.Fatal("SignBundle() returned empty signature")
	}

	got, err := VerifyBundle(*signed, pub)
	if err != nil {
		t.Fatalf("VerifyBundle() error: %v", err)
	}
	if got.CreatedBy != "host" {
		t.Errorf("VerifyBundle().CreatedBy = %q, want %q", got.CreatedBy, "host")
	}
	if len(got.Contents) != 2 {
		t.Errorf("VerifyBundle().Contents length = %d, want 2", len(got.Contents))
	}
}

func TestVerifyBundleTampered(t *testing.T) {
	pub, priv := generateTestKey(t)
	m := CreateManifest(testItems(), "host", "test")

	signed, err := SignBundle(m, priv)
	if err != nil {
		t.Fatalf("SignBundle() error: %v", err)
	}

	// tamper with manifest
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(signed.Manifest, &raw); err != nil {
		t.Fatalf("Unmarshal() error: %v", err)
	}
	raw["created_by"] = json.RawMessage(`"evil"`)
	tampered, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("Marshal() error: %v", err)
	}
	signed.Manifest = tampered

	_, err = VerifyBundle(*signed, pub)
	if err == nil {
		t.Error("VerifyBundle() expected error for tampered manifest, got nil")
	}
}

func TestVerifyItem(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.txt")
	content := []byte("hello world")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}

	hash, _, err := HashFile(path)
	if err != nil {
		t.Fatalf("HashFile() error: %v", err)
	}

	t.Run("correct hash", func(t *testing.T) {
		if err := VerifyItem(path, hash); err != nil {
			t.Errorf("VerifyItem() error: %v", err)
		}
	})

	t.Run("wrong hash", func(t *testing.T) {
		if err := VerifyItem(path, "badhash"); err == nil {
			t.Error("VerifyItem() expected error for wrong hash, got nil")
		}
	})
}

func TestWriteReadManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")

	m := CreateManifest(testItems(), "host", "roundtrip test")
	if err := WriteManifestFile(m, path); err != nil {
		t.Fatalf("WriteManifestFile() error: %v", err)
	}

	got, err := ReadManifestFile(path)
	if err != nil {
		t.Fatalf("ReadManifestFile() error: %v", err)
	}
	if got.CreatedBy != m.CreatedBy {
		t.Errorf("ReadManifestFile().CreatedBy = %q, want %q", got.CreatedBy, m.CreatedBy)
	}
	if got.Description != m.Description {
		t.Errorf("ReadManifestFile().Description = %q, want %q", got.Description, m.Description)
	}
	if len(got.Contents) != len(m.Contents) {
		t.Errorf("ReadManifestFile().Contents length = %d, want %d", len(got.Contents), len(m.Contents))
	}
	if got.TotalSize != m.TotalSize {
		t.Errorf("ReadManifestFile().TotalSize = %d, want %d", got.TotalSize, m.TotalSize)
	}
}

func TestHashFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.bin")
	content := []byte("deterministic content for hashing")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}

	hash, size, err := HashFile(path)
	if err != nil {
		t.Fatalf("HashFile() error: %v", err)
	}
	if size != int64(len(content)) {
		t.Errorf("HashFile() size = %d, want %d", size, len(content))
	}
	if len(hash) != 64 {
		t.Errorf("HashFile() hash length = %d, want 64", len(hash))
	}

	// hash again, should be identical
	hash2, _, err := HashFile(path)
	if err != nil {
		t.Fatalf("HashFile() second call error: %v", err)
	}
	if hash != hash2 {
		t.Errorf("HashFile() not deterministic: %q != %q", hash, hash2)
	}
}

func TestValidBundleItemTypes(t *testing.T) {
	types := ValidBundleItemTypes()
	expected := map[string]bool{
		"vuln_data":       true,
		"threat_intel":    true,
		"detection_rules": true,
		"update_binary":   true,
		"config":          true,
	}
	if len(types) != len(expected) {
		t.Errorf("ValidBundleItemTypes() length = %d, want %d", len(types), len(expected))
	}
	for _, typ := range types {
		if !expected[typ] {
			t.Errorf("ValidBundleItemTypes() unexpected type %q", typ)
		}
	}
}

package memimage

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/internal/xz"
)

func TestISFSafety_ByteBudgets(t *testing.T) {
	const valid = `{"user_types":{"synthetic":{"size":8,"fields":{"field":{"offset":0}}}}}`
	if isf, err := decodeISF(strings.NewReader(valid), false, int64(len(valid))); err != nil || isf == nil {
		t.Fatalf("at budget = %v, %v", isf, err)
	}
	if isf, err := decodeISF(strings.NewReader(valid), false, int64(len(valid)-1)); err == nil || isf != nil {
		t.Error("input byte budget not enforced")
	}
	if _, err := decodeISF(strings.NewReader(valid+" {}"), false, 1024); err == nil {
		t.Error("trailing second JSON document accepted")
	}
	var compressed bytes.Buffer
	w, err := xz.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write([]byte(valid + strings.Repeat(" ", 4096))); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeISF(bytes.NewReader(compressed.Bytes()), true, 1024); err == nil || !strings.Contains(err.Error(), "decompressed isf exceeds") {
		t.Errorf("expansion error = %v, want decompressed budget error", err)
	}
	if isf, err := decodeISF(bytes.NewReader(compressed.Bytes()), true, 8192); err != nil || isf == nil {
		t.Fatalf("valid xz = %v, %v", isf, err)
	}
	if _, err := decodeISF(bytes.NewReader(compressed.Bytes()[:compressed.Len()-4]), true, 8192); err == nil {
		t.Error("truncated xz accepted")
	}
}

func TestISFSafety_OversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	err = f.Truncate(maxISFBytes + 1)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if isf, err := LoadISF(path); err == nil || isf != nil {
		t.Error("oversized symbol file accepted")
	}
}

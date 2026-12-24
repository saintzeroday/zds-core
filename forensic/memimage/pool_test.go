package memimage

import (
	"os"
	"path/filepath"
	"testing"
)

// tempLayer writes data to a temp file and opens it as a physical layer.
func tempLayer(t *testing.T, data []byte) *Layer {
	t.Helper()
	p := filepath.Join(t.TempDir(), "img.raw")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write temp image: %v", err)
	}
	l, err := OpenLayer(p)
	if err != nil {
		t.Fatalf("open layer: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestScanPoolTag(t *testing.T) {
	// Build an image with the "TcpE" tag at two known positions.
	data := make([]byte, 0x400)
	tag := []byte("TcpE")
	positions := []int{0x40, 0x180}
	for _, p := range positions {
		copy(data[p:], tag)
	}
	img := &Image{L: tempLayer(t, data)}

	hits := img.ScanPoolTag([4]byte{'T', 'c', 'p', 'E'})
	if len(hits) != len(positions) {
		t.Fatalf("ScanPoolTag found %d hits, want %d", len(hits), len(positions))
	}
	for i, p := range positions {
		wantHeader := uint64(p) - poolTagOffset
		wantObject := wantHeader + poolHeaderSize
		if hits[i].HeaderOff != wantHeader {
			t.Errorf("hit %d HeaderOff = %#x, want %#x", i, hits[i].HeaderOff, wantHeader)
		}
		if hits[i].ObjectOff != wantObject {
			t.Errorf("hit %d ObjectOff = %#x, want %#x", i, hits[i].ObjectOff, wantObject)
		}
	}
}

func TestScanPoolTagAbsent(t *testing.T) {
	img := &Image{L: tempLayer(t, []byte("no tags here at all, just filler bytes"))}
	if hits := img.ScanPoolTag([4]byte{'T', 'c', 'p', 'E'}); len(hits) != 0 {
		t.Errorf("ScanPoolTag on tagless image = %d hits, want 0", len(hits))
	}
}

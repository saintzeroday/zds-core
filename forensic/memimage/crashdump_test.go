package memimage

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// buildFullDump builds a minimal DUMP_HEADER64 full crash dump with two 1-page
// runs (phys pages 0 and 2, leaving a gap at page 1). Page 0 carries 0xAA at
// phys 0x100, page 2 carries 0xBB at phys 0x2100.
func buildFullDump() []byte {
	const total = 0x4000
	b := make([]byte, total)
	copy(b[dumpSigOff:], "PAGE")
	copy(b[dumpValidOff:], "DU64")
	binary.LittleEndian.PutUint64(b[dumpDTBOff:], 0x1AA000)
	binary.LittleEndian.PutUint32(b[descRunsOff:], 2)
	// run0: BasePage 0, PageCount 1
	binary.LittleEndian.PutUint64(b[descRunArrayOff+0:], 0)
	binary.LittleEndian.PutUint64(b[descRunArrayOff+8:], 1)
	// run1: BasePage 2, PageCount 1
	binary.LittleEndian.PutUint64(b[descRunArrayOff+16:], 2)
	binary.LittleEndian.PutUint64(b[descRunArrayOff+24:], 1)
	b[0x2000+0x100] = 0xAA // phys 0x100  -> file 0x2100
	b[0x3000+0x100] = 0xBB // phys 0x2100 -> file 0x3100
	return b
}

func openBytes(t *testing.T, data []byte) *Layer {
	t.Helper()
	p := filepath.Join(t.TempDir(), "img.dmp")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	l, err := OpenLayer(p)
	if err != nil {
		t.Fatalf("OpenLayer: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestCrashDumpFullTranslation(t *testing.T) {
	l := openBytes(t, buildFullDump())
	if l.Kind() != "crashdump-full" {
		t.Fatalf("Kind = %q, want crashdump-full", l.Kind())
	}
	if l.dtbHint != 0x1AA000 {
		t.Errorf("dtbHint = %#x, want 0x1AA000", l.dtbHint)
	}
	// Present physical addresses translate and read correctly.
	if b, err := l.ReadPhys(0x100, 1); err != nil || b[0] != 0xAA {
		t.Errorf("ReadPhys(0x100) = %v, %v; want [0xAA], nil", b, err)
	}
	if b, err := l.ReadPhys(0x2100, 1); err != nil || b[0] != 0xBB {
		t.Errorf("ReadPhys(0x2100) = %v, %v; want [0xBB], nil", b, err)
	}
	// The gap page (phys 0x1000) is not present.
	if _, _, ok := l.physToFile(0x1000); ok {
		t.Error("physToFile(0x1000) ok=true, want false (gap page)")
	}
	if _, err := l.ReadPhys(0x1000, 1); err == nil {
		t.Error("ReadPhys on gap page: err=nil, want error")
	}
}

func TestFlatRawUnaffected(t *testing.T) {
	// A file not starting with the crash-dump signature stays flat 1:1.
	data := []byte("not a crash dump, just flat bytes 0123456789")
	l := openBytes(t, data)
	if l.Kind() != "raw" || l.pmap != nil {
		t.Fatalf("Kind=%q pmap=%v, want raw/nil", l.Kind(), l.pmap)
	}
	if b, err := l.ReadPhys(0, 3); err != nil || string(b) != "not" {
		t.Errorf("ReadPhys(0,3) = %q, %v; want \"not\", nil", b, err)
	}
}

func TestBitmapDumpRejected(t *testing.T) {
	b := make([]byte, 0x2010)
	copy(b[dumpSigOff:], "PAGE")
	copy(b[dumpValidOff:], "DU64")
	copy(b[dumpHeaderSize:], "SDMP") // bitmap sub-header signature
	p := filepath.Join(t.TempDir(), "bmp.dmp")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := OpenLayer(p); err == nil {
		t.Error("OpenLayer on bitmap dump: err=nil, want a clear unsupported error")
	}
}

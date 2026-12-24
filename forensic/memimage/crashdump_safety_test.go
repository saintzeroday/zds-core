package memimage

import (
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func crashSafetyDump(t *testing.T, size int, runs [][2]uint64) []byte {
	t.Helper()
	data := make([]byte, size)
	copy(data, "PAGEDU64")
	binary.LittleEndian.PutUint32(data[descRunsOff:], uint32(len(runs)))
	for i, run := range runs {
		binary.LittleEndian.PutUint64(data[descRunArrayOff+i*16:], run[0])
		binary.LittleEndian.PutUint64(data[descRunArrayOff+i*16+8:], run[1])
	}
	return data
}

func TestCrashSafety_RejectAmbiguousAndOverflowingRuns(t *testing.T) {
	tests := []struct {
		name string
		runs [][2]uint64
		size int
	}{
		{"duplicate physical base", [][2]uint64{{0, 1}, {0, 1}}, 0x4000},
		{"overlap", [][2]uint64{{0, 2}, {1, 1}}, 0x5000},
		{"unsorted overlap", [][2]uint64{{1, 1}, {0, 2}}, 0x5000},
		{"overlap hidden beyond EOF", [][2]uint64{{0, 1}, {0, 1}}, 0x3000},
		{"physical base multiplication overflow", [][2]uint64{{math.MaxUint64, 1}}, 0x3000},
		{"page count multiplication overflow", [][2]uint64{{0, math.MaxUint64}}, 0x3000},
		{"physical extent addition overflow", [][2]uint64{{math.MaxUint64 / 0x1000, 1}}, 0x3000},
		{"file extent addition overflow", [][2]uint64{{0, math.MaxUint64 / 0x1000}}, 0x3000},
		{"all runs absent", [][2]uint64{{0, 1}}, dumpHeaderSize},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "synthetic.dmp")
			if err := os.WriteFile(path, crashSafetyDump(t, tt.size, tt.runs), 0600); err != nil {
				t.Fatal(err)
			}
			layer, err := OpenLayer(path)
			if err == nil {
				layer.Close()
				t.Error("OpenLayer accepted malformed run map")
			}
		})
	}
}

func TestCrashSafety_UnsortedTranslationAndTruncation(t *testing.T) {
	data := crashSafetyDump(t, 0x3800, [][2]uint64{{2, 1}, {0, 1}})
	data[0x2100], data[0x3100] = 0xaa, 0xbb
	layer := openBytes(t, data)
	for _, tt := range []struct {
		phys uint64
		want byte
	}{{0x2100, 0xaa}, {0x100, 0xbb}} {
		got, err := layer.ReadPhys(tt.phys, 1)
		if err != nil || len(got) != 1 || got[0] != tt.want {
			t.Errorf("ReadPhys(%x) = %x, %v, want %x", tt.phys, got, err, tt.want)
		}
	}
	if _, err := layer.ReadPhys(0x800, 1); err == nil {
		t.Error("truncated physical tail is readable")
	}
	warnings := layer.Warnings()
	if len(warnings) != 1 || !strings.Contains(warnings[0], "2048") {
		t.Fatalf("warnings = %v, want 2048 discarded bytes", warnings)
	}
	warnings[0] = "changed"
	if layer.Warnings()[0] == "changed" {
		t.Error("Warnings exposes mutable acquisition state")
	}
}

func TestCrashSafety_FileExtentOverlap(t *testing.T) {
	if err := validateRunMap([]physRun{{phys: 0, file: 0x2000, size: 0x1000}, {phys: 0x2000, file: 0x2800, size: 0x1000}}); err == nil {
		t.Error("overlapping file extents accepted")
	}
	if err := validateRunMap([]physRun{{phys: 0, file: 0x2000, size: 0x1000}, {phys: 0x1000, file: 0x3000, size: 0x1000}}); err != nil {
		t.Errorf("adjacent runs rejected: %v", err)
	}
}

func TestCrashSafety_LayerReadBounds(t *testing.T) {
	layer := openBytes(t, []byte("synthetic raw image"))
	if _, _, ok := layer.physToFile(math.MaxUint64); ok {
		t.Error("wrapped physical address accepted")
	}
	for _, tt := range []struct {
		off  uint64
		size int
	}{{0, -1}, {math.MaxUint64, 8}, {1, math.MaxInt}} {
		if _, err := layer.readAt(tt.off, tt.size); err == nil {
			t.Errorf("readAt(%x,%d) accepted", tt.off, tt.size)
		}
	}
	if len(layer.Warnings()) != 0 {
		t.Error("ordinary raw image has acquisition warning")
	}
}

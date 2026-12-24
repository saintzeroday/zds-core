package memimage

import (
	"fmt"
	"math"
	"sort"
)

// crashdump.go teaches the layer to read Windows crash dumps (.dmp) in addition
// to flat raw images. A crash dump begins with a DUMP_HEADER64 ("PAGE"/"DU64")
// and does NOT store memory 1:1 — a full dump lists physical runs in a
// _PHYSICAL_MEMORY_DESCRIPTOR, and a bitmap dump packs only present pages after a
// present-page bitmap. Either way we build a physical->file run map so the rest
// of the engine (page-table walks, pool scans) works unchanged. A file that is
// not a crash dump is left flat (pmap == nil), so raw/lime images are unaffected.

// DUMP_HEADER64 field offsets (x64, architecturally stable — not build-varying).
const (
	dumpSigOff      = 0x0    // "PAGE"
	dumpValidOff    = 0x4    // "DU64"
	dumpDTBOff      = 0x10   // DirectoryTableBase
	dumpDescOff     = 0x88   // _PHYSICAL_MEMORY_DESCRIPTOR (full dump)
	dumpHeaderSize  = 0x2000 // physical data / bitmap header begins here
	descRunsOff     = dumpDescOff + 0x0
	descRunArrayOff = dumpDescOff + 0x10 // _PHYSICAL_MEMORY_RUN[] (BasePage,PageCount)
)

// detectCrashDump inspects the header and, if it is a crash dump, builds the
// physical run map. Non-crashdumps stay flat. Returns an error only for a crash
// dump we recognize but cannot map safely (better than a silent misread).
func (l *Layer) detectCrashDump() error {
	hdr, err := l.readAt(0, 8)
	if err != nil {
		return nil // too small to be a crash dump; treat as flat
	}
	if !(hdr[0] == 'P' && hdr[1] == 'A' && hdr[2] == 'G' && hdr[3] == 'E') {
		return nil // flat raw/lime image
	}
	if string(hdr[dumpValidOff:]) != "DU64" {
		return fmt.Errorf("crashdump: unsupported dump header format")
	}

	h, err := l.readAt(0, dumpHeaderSize)
	if err != nil {
		return fmt.Errorf("read crashdump header: %w", err)
	}
	l.dtbHint = le64(h[dumpDTBOff:]) & pteFrameMask

	// Bitmap-format dump? Its sub-header sits right after the DUMP_HEADER64.
	if sig, err := l.readAt(dumpHeaderSize, 4); err == nil && isBitmapSig(sig) {
		return fmt.Errorf("bitmap-format crash dump detected (unsupported): convert to raw first, " +
			"e.g. `vol -f <img.dmp> -o . windows.memmap --dump` or a dmp->raw tool, then run against the .raw")
	}

	// Full dump: map the physical runs.
	numRuns := le32(h[descRunsOff:])
	if numRuns == 0 || numRuns > 0x1FF {
		return fmt.Errorf("crashdump: implausible run count %d (is this a kernel-only dump?)", numRuns)
	}
	runs := make([]physRun, 0, numRuns)
	fileOff := uint64(dumpHeaderSize)
	for i := uint32(0); i < numRuns; i++ {
		off := descRunArrayOff + int(i)*16
		if off+16 > len(h) {
			return fmt.Errorf("crashdump: run table overruns header")
		}
		basePage := le64(h[off:])
		pageCount := le64(h[off+8:])
		if pageCount == 0 {
			continue
		}
		if basePage > math.MaxUint64/0x1000 || pageCount > math.MaxUint64/0x1000 {
			return fmt.Errorf("crashdump: physical run page arithmetic overflows")
		}
		size := pageCount * 0x1000
		if basePage*0x1000 > math.MaxUint64-size || fileOff > math.MaxUint64-size {
			return fmt.Errorf("crashdump: physical run extent overflows")
		}
		runs = append(runs, physRun{
			phys: basePage * 0x1000,
			file: fileOff,
			size: size,
		})
		fileOff += size
	}
	if len(runs) == 0 {
		return fmt.Errorf("crashdump: no physical runs mapped")
	}
	// Validate declared extents before clamping: truncated bytes must not hide
	// an ambiguous physical mapping in the source descriptor.
	if err := validateRunMap(runs); err != nil {
		return err
	}
	trimmed := l.clampRunsToFile(runs)
	mapped := runs[:0]
	for _, run := range runs {
		if run.size != 0 {
			mapped = append(mapped, run)
		}
	}
	runs = mapped
	if len(runs) == 0 {
		return fmt.Errorf("crashdump: no physical runs remain within the file")
	}
	if trimmed != 0 {
		l.mapWarnings = append(l.mapWarnings, fmt.Sprintf("crashdump is truncated: %d declared bytes are unavailable", trimmed))
	}
	l.pmap = runs
	l.kind = "crashdump-full"
	return nil
}

// validateRunMap rejects ambiguous physical or file mappings and sorts by
// physical base without changing which file bytes back each run.
func validateRunMap(runs []physRun) error {
	for _, run := range runs {
		if run.size == 0 || run.phys > math.MaxUint64-run.size || run.file > math.MaxUint64-run.size {
			return fmt.Errorf("crashdump: invalid run extent")
		}
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].phys < runs[j].phys })
	for i := 1; i < len(runs); i++ {
		if runs[i].phys < runs[i-1].phys+runs[i-1].size {
			return fmt.Errorf("crashdump: physical runs overlap")
		}
	}
	byFile := append([]physRun(nil), runs...)
	sort.Slice(byFile, func(i, j int) bool { return byFile[i].file < byFile[j].file })
	for i := 1; i < len(byFile); i++ {
		if byFile[i].file < byFile[i-1].file+byFile[i-1].size {
			return fmt.Errorf("crashdump: run file extents overlap")
		}
	}
	return nil
}

// clampRunsToFile trims any run (or its tail) that extends past the file.
func (l *Layer) clampRunsToFile(runs []physRun) uint64 {
	max := uint64(l.size)
	var trimmed uint64
	for i := range runs {
		if runs[i].file >= max {
			trimmed += runs[i].size
			runs[i].size = 0
			continue
		}
		if runs[i].size > max-runs[i].file {
			trimmed += runs[i].size - (max - runs[i].file)
			runs[i].size = max - runs[i].file
		}
	}
	return trimmed
}

func isBitmapSig(b []byte) bool {
	// "SDMP" (kernel/summary bitmap) or "FDMP" (full bitmap).
	return len(b) >= 4 && (b[0] == 'S' || b[0] == 'F') && b[1] == 'D' && b[2] == 'M' && b[3] == 'P'
}

// Package memscan analyzes raw memory images (.raw) for anti-EDR and malware
// indicators without loading the whole image into memory. It is pure Go (no
// CGO, no libyara) so it cross-compiles wherever ZDS Core does.
//
// The design is deliberately honest about scope: this performs byte-level
// pattern, string, entropy, and YARA-string analysis plus a clean-vs-dirty
// diff. It does NOT reconstruct kernel structures (EPROCESS/KDBG/handle
// tables) the way a full Volatility profile would. Reports say exactly what
// was inspected so downstream claims stay truthful.
//
// Files:
//   - reader.go:     streaming windowed reader over a .raw (overlap-aware)
//   - carve.go:      ASCII + UTF-16LE string extraction with offsets
//   - yaramatch.go:  pure-Go YARA string matcher (text/hex/wildcard + basic conditions)
//   - indicators.go: anti-EDR heuristic library (AMSI/ETW patch, injection, etc.)
//   - entropy.go:    sliding-window Shannon entropy region flagging
//   - attack.go:     indicator/rule -> MITRE ATT&CK mapping
//   - report.go:     ScanReport/Finding types + JSON/human rendering
//   - scan.go:       ScanImage orchestrator — one streaming pass over an image
//   - diff.go:       isolate findings unique to a dirty image vs a clean baseline
package memscan

import (
	"fmt"
	"io"
	"os"
)

// Defaults for the windowed reader. A window is the working buffer scanned in
// one pass; the overlap tail is re-scanned at the head of the next window so a
// pattern straddling a window boundary is still found (exactly once, because
// the carver/matchers dedupe by absolute offset).
const (
	DefaultWindow  = 4 << 20 // 4 MiB working window
	DefaultOverlap = 4 << 10 // 4 KiB carry-over tail
	// DefaultMaxSize caps the image we will scan, a guardrail against a
	// truncated/bogus size field claiming an absurd length.
	DefaultMaxSize = 64 << 30 // 64 GiB
)

// Window is one scanned slice of the image. Off is the absolute file offset of
// Data[0]. Data must not be retained past the callback — it is reused.
type Window struct {
	Off  int64
	Data []byte
}

// Reader streams a .raw image in overlapping windows.
type Reader struct {
	f        *os.File
	size     int64
	window   int
	overlap  int
	progress func(scanned, total int64)
}

// Open prepares a streaming reader over the raw image at path. The file must be
// a regular file no larger than maxSize (use DefaultMaxSize for the default).
func Open(path string, maxSize int64) (*Reader, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat image: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	if maxSize <= 0 {
		maxSize = DefaultMaxSize
	}
	if fi.Size() > maxSize {
		return nil, fmt.Errorf("image is %d bytes, exceeds max %d", fi.Size(), maxSize)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open image: %w", err)
	}
	return &Reader{
		f:       f,
		size:    fi.Size(),
		window:  DefaultWindow,
		overlap: DefaultOverlap,
	}, nil
}

// Size returns the image size in bytes.
func (r *Reader) Size() int64 { return r.size }

// Path returns the underlying file name.
func (r *Reader) Path() string { return r.f.Name() }

// SetProgress installs a callback invoked after each window with bytes scanned
// so far and the total. It is optional.
func (r *Reader) SetProgress(fn func(scanned, total int64)) { r.progress = fn }

// SetWindow overrides the window and overlap sizes (mainly for tests). Overlap
// must be smaller than window.
func (r *Reader) SetWindow(window, overlap int) error {
	if window <= 0 || overlap < 0 || overlap >= window {
		return fmt.Errorf("invalid window=%d overlap=%d", window, overlap)
	}
	r.window, r.overlap = window, overlap
	return nil
}

// Close releases the underlying file.
func (r *Reader) Close() error { return r.f.Close() }

// Each invokes fn for every overlapping window of the image in order. Windows
// after the first begin overlap bytes before the new data so cross-boundary
// patterns are covered. Returning an error from fn stops iteration.
func (r *Reader) Each(fn func(w Window) error) error {
	if r.size == 0 {
		return nil
	}
	buf := make([]byte, r.window)
	var start int64 // absolute offset of buf[0] for the current window

	for start < r.size {
		// Where fresh bytes go in buf: after the retained overlap (0 on the
		// first window).
		var head int
		if start != 0 {
			head = r.overlap
		}
		toRead := len(buf) - head
		if int64(toRead) > r.size-(start+int64(head)) {
			toRead = int(r.size - (start + int64(head)))
		}
		n, err := r.f.ReadAt(buf[head:head+toRead], start+int64(head))
		if err != nil && err != io.EOF {
			return fmt.Errorf("read at %d: %w", start+int64(head), err)
		}
		filled := head + n
		if filled == 0 {
			break
		}
		if cbErr := fn(Window{Off: start, Data: buf[:filled]}); cbErr != nil {
			return cbErr
		}
		if r.progress != nil {
			r.progress(start+int64(filled), r.size)
		}
		if start+int64(filled) >= r.size {
			break
		}
		// Advance so the next window's overlap tail equals this window's last
		// overlap bytes, then copy them to the front.
		nextStart := start + int64(filled) - int64(r.overlap)
		copy(buf[:r.overlap], buf[filled-r.overlap:filled])
		start = nextStart
	}
	return nil
}

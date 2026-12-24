package memscan

// String carving: pull human-readable ASCII and UTF-16LE runs out of raw bytes
// with their absolute offsets. Offsets let the diff and reporting layers point
// an analyst at exactly where in the image something lives.

// CarvedString is one extracted string with the absolute file offset of its
// first byte and whether it was UTF-16LE (wide) or ASCII.
type CarvedString struct {
	Off  int64  `json:"offset"`
	Text string `json:"text"`
	Wide bool   `json:"wide"`
}

// isPrintableASCII reports whether b is a printable ASCII byte (incl. space and
// tab) suitable for a carved string.
func isPrintableASCII(b byte) bool {
	return b == '\t' || (b >= 0x20 && b <= 0x7e)
}

// carveASCII appends printable ASCII runs of at least minLen from data (whose
// first byte is at absolute offset base) to out.
func carveASCII(data []byte, base int64, minLen int, out []CarvedString) []CarvedString {
	start := -1
	for i := 0; i < len(data); i++ {
		if isPrintableASCII(data[i]) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if i-start >= minLen {
				out = append(out, CarvedString{Off: base + int64(start), Text: string(data[start:i])})
			}
			start = -1
		}
	}
	if start >= 0 && len(data)-start >= minLen {
		out = append(out, CarvedString{Off: base + int64(start), Text: string(data[start:])})
	}
	return out
}

// carveUTF16LE appends printable UTF-16LE runs (ASCII-range code units with a
// zero high byte) of at least minLen characters from data to out. This is the
// common Windows wide-string shape; we intentionally keep it to the ASCII range
// so we match API names, paths, and tool strings without a full Unicode decode.
func carveUTF16LE(data []byte, base int64, minLen int, out []CarvedString) []CarvedString {
	start := -1
	i := 0
	for i+1 < len(data) {
		lo, hi := data[i], data[i+1]
		if hi == 0 && isPrintableASCII(lo) {
			if start < 0 {
				start = i
			}
			i += 2
			continue
		}
		if start >= 0 {
			chars := (i - start) / 2
			if chars >= minLen {
				out = append(out, CarvedString{Off: base + int64(start), Text: decodeWideASCII(data[start:i]), Wide: true})
			}
			start = -1
		}
		i++
	}
	if start >= 0 {
		chars := (len(data) - start) / 2
		if chars >= minLen {
			// Trim to an even length for clean decoding.
			end := start + chars*2
			out = append(out, CarvedString{Off: base + int64(start), Text: decodeWideASCII(data[start:end]), Wide: true})
		}
	}
	return out
}

// decodeWideASCII turns a UTF-16LE ASCII-range byte run into a string by taking
// every low byte.
func decodeWideASCII(b []byte) string {
	s := make([]byte, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		s = append(s, b[i])
	}
	return string(s)
}

// CarveStrings extracts ASCII and UTF-16LE strings of at least minLen from a
// single window. Callers dedupe across overlapping windows by absolute offset.
func CarveStrings(w Window, minLen int) []CarvedString {
	if minLen < 1 {
		minLen = 1
	}
	var out []CarvedString
	out = carveASCII(w.Data, w.Off, minLen, out)
	out = carveUTF16LE(w.Data, w.Off, minLen, out)
	return out
}

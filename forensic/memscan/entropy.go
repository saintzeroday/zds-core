package memscan

import "math"

// Byte-level Shannon entropy over sliding windows. High entropy (near 8.0 bits/
// byte) flags packed, encrypted, or compressed regions — the shape of shellcode
// blobs and staged payloads. This is a byte-correct version of the string-based
// appsec.ShannonEntropy (which decodes runes and is wrong for binary).

// EntropyRegion is a coalesced run of high-entropy windows.
type EntropyRegion struct {
	Off     int64   `json:"offset"`
	Size    int64   `json:"size"`
	Entropy float64 `json:"entropy"` // max window entropy in the region
}

// Entropy configuration.
const (
	EntropyWindow    = 256   // bytes per measurement window
	EntropyThreshold = 7.2   // bits/byte; above this a window is "high"
	entropyMaxGap    = 0     // windows must be adjacent to coalesce
)

// byteEntropy computes Shannon entropy (bits/byte) of a byte slice.
func byteEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	n := float64(len(b))
	var e float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		e -= p * math.Log2(p)
	}
	return e
}

// entropyScan tracks high-entropy regions across streamed windows. Because the
// reader's windows overlap, we advance the entropy cursor to an absolute offset
// and skip bytes we already measured.
type entropyScan struct {
	regions   []EntropyRegion
	nextOff   int64 // next absolute offset we still need to measure
	curOff    int64 // start of the open region, -1 if none
	curEnd    int64
	curMax    float64
}

func newEntropyScan() *entropyScan { return &entropyScan{curOff: -1} }

// feed measures new (non-overlapping) bytes in w in EntropyWindow steps.
func (es *entropyScan) feed(w Window) {
	data := w.Data
	base := w.Off
	// Skip the part of this window we already measured via overlap.
	if es.nextOff > base {
		skip := es.nextOff - base
		if skip >= int64(len(data)) {
			return
		}
		data = data[skip:]
		base = es.nextOff
	}
	for off := 0; off+EntropyWindow <= len(data); off += EntropyWindow {
		abs := base + int64(off)
		e := byteEntropy(data[off : off+EntropyWindow])
		if e >= EntropyThreshold {
			if es.curOff < 0 {
				es.curOff = abs
				es.curMax = e
			} else if e > es.curMax {
				es.curMax = e
			}
			es.curEnd = abs + EntropyWindow
		} else if es.curOff >= 0 {
			es.closeRegion()
		}
	}
	// Advance cursor to the last full-window boundary we measured.
	full := (int64(len(data)) / EntropyWindow) * EntropyWindow
	es.nextOff = base + full
}

func (es *entropyScan) closeRegion() {
	es.regions = append(es.regions, EntropyRegion{
		Off:     es.curOff,
		Size:    es.curEnd - es.curOff,
		Entropy: math.Round(es.curMax*100) / 100,
	})
	es.curOff = -1
	es.curMax = 0
}

func (es *entropyScan) finalize() []EntropyRegion {
	if es.curOff >= 0 {
		es.closeRegion()
	}
	return es.regions
}

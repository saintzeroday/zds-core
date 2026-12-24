package memscan

import (
	"fmt"
	"time"
)

// scan.go ties the streaming reader to the carver, entropy scanner, indicator
// library, and (optional) YARA rule set — one pass over the image, no second
// read, memory bounded by the window size regardless of image size. A 13.75 GiB
// raw image is scanned in 4 MiB windows, so peak memory stays flat.

// Options controls a scan. The zero value is valid: default window/overlap,
// default min string length, all default indicators, no YARA rules.
type Options struct {
	// Rules is an optional compiled YARA rule set. Nil skips YARA scanning.
	Rules *RuleSet
	// MinStringLen is the shortest carved string considered (default 6).
	MinStringLen int
	// MaxSize caps the image size accepted (0 = DefaultMaxSize).
	MaxSize int64
	// Progress, if set, is called after each window with bytes scanned / total.
	Progress func(scanned, total int64)
}

const defaultMinStringLen = 6

// ScanImage scans the raw memory image at path and returns a report. It is the
// single entry point callers should use; the individual scanners are exported
// for testing and advanced composition.
func ScanImage(path string, opts Options) (*ScanReport, error) {
	minLen := opts.MinStringLen
	if minLen <= 0 {
		minLen = defaultMinStringLen
	}

	r, err := Open(path, opts.MaxSize)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	if opts.Progress != nil {
		r.SetProgress(opts.Progress)
	}

	report := &ScanReport{
		Image:     r.Path(),
		Size:      r.Size(),
		ScannedAt: time.Now().UTC(),
		MinStrLen: minLen,
	}

	// Per-image accumulators.
	es := newEntropyScan()
	var ys *YaraScan
	if opts.Rules != nil {
		ys = opts.Rules.NewScan()
	}
	// Dedupe indicator findings across overlapping windows by (rule, offset).
	seen := make(map[string]struct{})

	scanErr := r.Each(func(w Window) error {
		es.feed(w)
		if ys != nil {
			ys.Feed(w)
		}
		for _, cs := range CarveStrings(w, minLen) {
			for _, f := range scanString(cs) {
				key := fmt.Sprintf("%s|%d", f.Rule, f.Offset)
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				report.Findings = append(report.Findings, f)
			}
		}
		report.Stats.BytesScanned = w.Off + int64(len(w.Data))
		return nil
	})
	if scanErr != nil {
		return nil, scanErr
	}

	report.Stats.Indicators = len(report.Findings)

	// YARA hits become findings too.
	if ys != nil {
		hits, warnings := ys.Finalize()
		report.Warnings = append(report.Warnings, warnings...)
		for _, h := range hits {
			off := int64(-1)
			for _, sm := range h.Strings {
				if off < 0 || sm.Off < off {
					off = sm.Off
				}
			}
			report.Findings = append(report.Findings, Finding{
				Category: "yara",
				Rule:     h.Rule,
				Title:    "YARA rule matched: " + h.Rule,
				Severity: SevHigh,
				Offset:   off,
				Detail:   fmt.Sprintf("%d string(s) matched", len(h.Strings)),
			})
			report.Stats.YaraHits++
		}
	}

	// Entropy regions.
	report.Entropy = es.finalize()
	for _, reg := range report.Entropy {
		report.Stats.EntropyBytes += reg.Size
	}

	report.sortFindings()
	return report, nil
}

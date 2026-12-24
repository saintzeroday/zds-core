package promptguard

import "time"

// Verdict represents the outcome of scanning.
type Verdict int

const (
	VerdictClean      Verdict = iota // no injection detected
	VerdictSuspicious                // possible injection, flag for review
	VerdictMalicious                 // definite injection, block
)

func (v Verdict) String() string {
	switch v {
	case VerdictClean:
		return "clean"
	case VerdictSuspicious:
		return "suspicious"
	case VerdictMalicious:
		return "malicious"
	default:
		return "unknown"
	}
}

// ScanResult from a single scanner.
type ScanResult struct {
	Scanner string   // scanner name
	Verdict Verdict  // outcome
	Score   float64  // 0.0 (clean) to 1.0 (malicious)
	Reasons []string // human-readable explanations
}

// PipelineResult from all scanners combined.
type PipelineResult struct {
	Verdict  Verdict       // worst verdict across all scanners
	Score    float64       // weighted composite score
	Results  []ScanResult  // individual scanner results
	Blocked  bool          // true if score exceeds threshold
	Duration time.Duration // total scan time
}

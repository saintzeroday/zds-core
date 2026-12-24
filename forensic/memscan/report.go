package memscan

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// Severity levels, lowercase to match the rest of ZDS Core.
const (
	SevCritical = "critical"
	SevHigh     = "high"
	SevMedium   = "medium"
	SevLow      = "low"
	SevInfo     = "info"
)

// severityRank orders severities for sorting (higher = more severe).
func severityRank(s string) int {
	switch s {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	case SevInfo:
		return 1
	}
	return 0
}

// Finding is one indicator, YARA, or heuristic hit inside an image. Offset is the
// absolute byte offset in the image where the evidence begins.
type Finding struct {
	Category string   `json:"category"` // "indicator", "yara", "entropy"
	Rule     string   `json:"rule"`     // indicator/rule id
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Offset   int64    `json:"offset"`
	Evidence string   `json:"evidence,omitempty"` // short, redacted snippet
	Detail   string   `json:"detail,omitempty"`
	Attack   []string `json:"attack,omitempty"` // MITRE ATT&CK technique IDs
}

// ScanReport is the full result of inspecting one image. It states exactly what
// was inspected so downstream claims stay truthful (see package doc).
type ScanReport struct {
	Image     string          `json:"image"`
	Size      int64           `json:"size"`
	ScannedAt time.Time       `json:"scanned_at"`
	MinStrLen int             `json:"min_string_len"`
	Findings  []Finding       `json:"findings"`
	Entropy   []EntropyRegion `json:"high_entropy_regions"`
	Warnings  []string        `json:"warnings,omitempty"`
	Stats     Stats           `json:"stats"`
}

// Stats records what the scan covered.
type Stats struct {
	BytesScanned int64 `json:"bytes_scanned"`
	Indicators   int   `json:"indicator_hits"`
	YaraHits     int   `json:"yara_hits"`
	EntropyBytes int64 `json:"high_entropy_bytes"`
}

// sortFindings orders findings by severity (desc) then offset (asc) for stable,
// analyst-friendly output.
func (r *ScanReport) sortFindings() {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		ri, rj := severityRank(r.Findings[i].Severity), severityRank(r.Findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return r.Findings[i].Offset < r.Findings[j].Offset
	})
}

// CountBySeverity tallies findings per severity level.
func (r *ScanReport) CountBySeverity() map[string]int {
	m := map[string]int{}
	for _, f := range r.Findings {
		m[f.Severity]++
	}
	return m
}

// WriteJSON renders the report as indented JSON.
func (r *ScanReport) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText renders a human-readable summary of the report.
func (r *ScanReport) WriteText(w io.Writer) {
	fmt.Fprintf(w, "Memory image scan: %s\n", r.Image)
	fmt.Fprintf(w, "  size:      %s\n", humanBytes(r.Size))
	fmt.Fprintf(w, "  scanned:   %s of %s\n", humanBytes(r.Stats.BytesScanned), humanBytes(r.Size))
	fmt.Fprintf(w, "  findings:  %d (%d indicator, %d yara)\n", len(r.Findings), r.Stats.Indicators, r.Stats.YaraHits)
	fmt.Fprintf(w, "  entropy:   %d high-entropy region(s), %s\n", len(r.Entropy), humanBytes(r.Stats.EntropyBytes))

	counts := r.CountBySeverity()
	if len(counts) > 0 {
		var parts []string
		for _, s := range []string{SevCritical, SevHigh, SevMedium, SevLow, SevInfo} {
			if counts[s] > 0 {
				parts = append(parts, fmt.Sprintf("%s=%d", s, counts[s]))
			}
		}
		fmt.Fprintf(w, "  severity:  %s\n", strings.Join(parts, " "))
	}

	if len(r.Findings) > 0 {
		fmt.Fprintln(w, "\nFindings:")
		for _, f := range r.Findings {
			fmt.Fprintf(w, "  [%-8s] %s @ 0x%x  (%s)\n", f.Severity, f.Title, f.Offset, f.Rule)
			if f.Evidence != "" {
				fmt.Fprintf(w, "             evidence: %s\n", f.Evidence)
			}
			if len(f.Attack) > 0 {
				fmt.Fprintf(w, "             att&ck:   %s\n", strings.Join(f.Attack, ", "))
			}
		}
	}

	if len(r.Warnings) > 0 {
		fmt.Fprintln(w, "\nWarnings:")
		for _, wn := range r.Warnings {
			fmt.Fprintf(w, "  - %s\n", wn)
		}
	}
}

// humanBytes renders a byte count in IEC units.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

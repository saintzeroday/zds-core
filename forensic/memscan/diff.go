package memscan

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// diff.go isolates what is unique to a suspected-dirty image versus a known-clean
// baseline of the same host. Offsets differ between two captures, so findings are
// matched by IDENTITY (category|rule|evidence), not by offset — a Cobalt Strike
// string in the dirty image that never appears in the clean one is the signal.
// This is the "two files" workflow: clean.raw as baseline, dirty.raw under
// suspicion.

// DiffReport is the result of comparing a clean baseline to a dirty image.
type DiffReport struct {
	Clean       string    `json:"clean_image"`
	Dirty       string    `json:"dirty_image"`
	OnlyInDirty []Finding `json:"only_in_dirty"` // the actionable set
	OnlyInClean []Finding `json:"only_in_clean"` // baseline-only (context)
	Shared      int       `json:"shared"`
	// NewEntropyRegions counts high-entropy regions in the dirty image beyond the
	// clean image's count — a coarse signal of newly staged/packed memory.
	NewEntropyRegions int `json:"new_entropy_regions"`
}

// identityKey groups equivalent findings across images. Offset is deliberately
// excluded because the same artifact lands at a different address each capture.
func identityKey(f Finding) string {
	return strings.Join([]string{f.Category, f.Rule, f.Evidence}, "|")
}

// Diff compares two scan reports and returns what is unique to each. The dirty
// report's findings that have no identity match in the clean report are the
// incident-relevant set.
func Diff(clean, dirty *ScanReport) *DiffReport {
	cleanKeys := make(map[string]struct{}, len(clean.Findings))
	for _, f := range clean.Findings {
		cleanKeys[identityKey(f)] = struct{}{}
	}
	dirtyKeys := make(map[string]struct{}, len(dirty.Findings))
	for _, f := range dirty.Findings {
		dirtyKeys[identityKey(f)] = struct{}{}
	}

	d := &DiffReport{Clean: clean.Image, Dirty: dirty.Image}

	// Dedupe by identity so repeated artifacts collapse to one row.
	emittedDirty := make(map[string]struct{})
	for _, f := range dirty.Findings {
		k := identityKey(f)
		if _, inClean := cleanKeys[k]; inClean {
			d.Shared++
			continue
		}
		if _, dup := emittedDirty[k]; dup {
			continue
		}
		emittedDirty[k] = struct{}{}
		d.OnlyInDirty = append(d.OnlyInDirty, f)
	}

	emittedClean := make(map[string]struct{})
	for _, f := range clean.Findings {
		k := identityKey(f)
		if _, inDirty := dirtyKeys[k]; inDirty {
			continue
		}
		if _, dup := emittedClean[k]; dup {
			continue
		}
		emittedClean[k] = struct{}{}
		d.OnlyInClean = append(d.OnlyInClean, f)
	}

	if n := len(dirty.Entropy) - len(clean.Entropy); n > 0 {
		d.NewEntropyRegions = n
	}

	sortDiffFindings(d.OnlyInDirty)
	sortDiffFindings(d.OnlyInClean)
	return d
}

func sortDiffFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := severityRank(fs[i].Severity), severityRank(fs[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return fs[i].Rule < fs[j].Rule
	})
}

// Infected reports whether the dirty image has any dirty-only finding at medium
// severity or above — i.e. new suspicious artifacts not present in the baseline.
func (d *DiffReport) Infected() bool {
	for _, f := range d.OnlyInDirty {
		if severityRank(f.Severity) >= severityRank(SevMedium) {
			return true
		}
	}
	return false
}

// WriteText renders a human-readable diff focused on the dirty-only findings.
func (d *DiffReport) WriteText(w io.Writer) {
	verdict := "CLEAN"
	if d.Infected() {
		verdict = "INFECTED"
	}
	fmt.Fprintf(w, "Baseline diff\n")
	fmt.Fprintf(w, "  clean:   %s\n", d.Clean)
	fmt.Fprintf(w, "  dirty:   %s\n", d.Dirty)
	fmt.Fprintf(w, "  verdict: %s (triage — confirm with Volatility edrhook)\n", verdict)
	fmt.Fprintf(w, "  shared findings:   %d\n", d.Shared)
	fmt.Fprintf(w, "  new entropy regions: %d\n", d.NewEntropyRegions)

	if len(d.OnlyInDirty) == 0 {
		fmt.Fprintln(w, "\nNo new findings in the dirty image versus the baseline.")
		return
	}
	fmt.Fprintf(w, "\nNew in dirty image (%d):\n", len(d.OnlyInDirty))
	for _, f := range d.OnlyInDirty {
		fmt.Fprintf(w, "  [%-8s] %s @ 0x%x  (%s)\n", f.Severity, f.Title, f.Offset, f.Rule)
		if f.Evidence != "" {
			fmt.Fprintf(w, "             evidence: %s\n", f.Evidence)
		}
		if len(f.Attack) > 0 {
			fmt.Fprintf(w, "             att&ck:   %s\n", strings.Join(f.Attack, ", "))
		}
	}
}

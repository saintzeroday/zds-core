package memscan

import "sort"

// attack.go maps the ATT&CK technique IDs attached to findings into a deduped,
// named summary. Technique names come from a small local table so memscan does
// not hard-depend on the redteam package's runtime state; the IDs used here are
// the injection/defense-evasion techniques the indicator library references.

// techniqueNames maps the technique IDs used by DefaultIndicators to names. Keep
// in sync with the Attack fields above; an unknown ID renders with an empty name.
var techniqueNames = map[string]string{
	"T1003.001": "OS Credential Dumping: LSASS Memory",
	"T1055":     "Process Injection",
	"T1055.001": "Process Injection: DLL Injection",
	"T1055.002": "Process Injection: PE Injection",
	"T1055.004": "Process Injection: APC Injection",
	"T1055.005": "Process Injection: Thread Local Storage",
	"T1056.004": "Input Capture: Credential API Hooking",
	"T1059":     "Command and Scripting Interpreter",
	"T1071":     "Application Layer Protocol",
	"T1105":     "Ingress Tool Transfer",
	"T1562.001": "Impair Defenses: Disable or Modify Tools",
	"T1562.006": "Impair Defenses: Indicator Blocking",
	"T1574":     "Hijack Execution Flow",
	"T1620":     "Reflective Code Loading",
}

// Technique is a deduped ATT&CK technique referenced by a report's findings,
// with how many findings referenced it.
type Technique struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Techniques returns the ATT&CK techniques referenced across all findings,
// sorted by hit count (desc) then ID.
func (r *ScanReport) Techniques() []Technique {
	counts := map[string]int{}
	for _, f := range r.Findings {
		for _, id := range f.Attack {
			counts[id]++
		}
	}
	out := make([]Technique, 0, len(counts))
	for id, c := range counts {
		out = append(out, Technique{ID: id, Name: techniqueNames[id], Count: c})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ID < out[j].ID
	})
	return out
}

package compliance

import "sort"

// ControlResult is the assessed state of a single control within a framework.
type ControlResult struct {
	Control string   `json:"control"`
	Status  string   `json:"status"` // "pass" or "fail"
	Checks  []string `json:"checks"` // contributing native check IDs
}

// FrameworkReport is a compliance assessment against one framework.
type FrameworkReport struct {
	Framework Framework       `json:"framework"`
	Controls  []ControlResult `json:"controls"`
	Assessed  int             `json:"assessed_controls"`
	Passed    int             `json:"passed"`
	Failed    int             `json:"failed"`
	Score     int             `json:"score"` // percent of assessed controls passing
}

// Report builds a framework compliance report from native check results.
// checkResults maps a check ID to its status ("pass" or "fail"); checks absent
// from the map are simply not assessed. A control passes only if every
// contributing check passes, and fails if any contributing check fails — the
// conservative posture an auditor expects.
func Report(fw Framework, checkResults map[string]string) FrameworkReport {
	type agg struct {
		checks  []string
		anyFail bool
	}
	controls := map[string]*agg{}

	for checkID, status := range checkResults {
		for _, ctrl := range ControlsFor(checkID, fw.ID) {
			a := controls[ctrl]
			if a == nil {
				a = &agg{}
				controls[ctrl] = a
			}
			a.checks = append(a.checks, checkID)
			if status == "fail" {
				a.anyFail = true
			}
		}
	}

	ids := make([]string, 0, len(controls))
	for c := range controls {
		ids = append(ids, c)
	}
	sort.Strings(ids)

	rep := FrameworkReport{Framework: fw}
	for _, c := range ids {
		a := controls[c]
		status := "pass"
		if a.anyFail {
			status = "fail"
		}
		sort.Strings(a.checks)
		rep.Controls = append(rep.Controls, ControlResult{Control: c, Status: status, Checks: a.checks})
		rep.Assessed++
		if a.anyFail {
			rep.Failed++
		} else {
			rep.Passed++
		}
	}
	if rep.Assessed > 0 {
		rep.Score = rep.Passed * 100 / rep.Assessed
	}
	return rep
}

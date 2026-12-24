package casemgmt

import "time"

// CalculateMetrics computes aggregate metrics across a set of cases.
func CalculateMetrics(cases []Case) CaseMetrics {
	m := CaseMetrics{
		ByStatus:   make(map[string]int),
		BySeverity: make(map[string]int),
		ByCategory: make(map[string]int),
	}

	var totalResolution float64
	var resolvedCount int

	for _, c := range cases {
		m.TotalCases++
		m.ByStatus[c.Status]++
		m.BySeverity[c.Severity]++
		m.ByCategory[c.Category]++

		if c.Status == "open" || c.Status == "investigating" || c.Status == "pending_action" {
			m.OpenCases++
		}

		if IsSLABreached(c) {
			m.SLABreaches++
		}

		if d := ResolutionTime(c); d != nil {
			totalResolution += d.Hours() / 24.0
			resolvedCount++
		}
	}

	if resolvedCount > 0 {
		m.AvgResolutionDays = totalResolution / float64(resolvedCount)
	}

	return m
}

// ResolutionTime returns the duration from creation to resolution.
// Returns nil if the case has not been resolved.
func ResolutionTime(c Case) *time.Duration {
	if c.ResolvedAt == nil {
		return nil
	}
	d := c.ResolvedAt.Sub(c.CreatedAt)
	return &d
}

// AverageResolutionTime returns the mean resolution time across cases.
// Only resolved cases are considered. Returns zero if none are resolved.
func AverageResolutionTime(cases []Case) time.Duration {
	var total time.Duration
	var count int
	for _, c := range cases {
		if d := ResolutionTime(c); d != nil {
			total += *d
			count++
		}
	}
	if count == 0 {
		return 0
	}
	return total / time.Duration(count)
}

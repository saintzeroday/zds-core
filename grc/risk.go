package grc

import (
	"fmt"
	"math"
	"time"
)

// CalculateInherentScore returns likelihood * impact (1-25).
func CalculateInherentScore(likelihood, impact int) int {
	return likelihood * impact
}

// CalculateResidualScore returns inherentScore * (1 - controlEffectiveness).
// controlEffectiveness must be between 0.0 and 1.0.
func CalculateResidualScore(inherentScore int, controlEffectiveness float64) int {
	if controlEffectiveness < 0 {
		controlEffectiveness = 0
	}
	if controlEffectiveness > 1 {
		controlEffectiveness = 1
	}
	return int(math.Round(float64(inherentScore) * (1 - controlEffectiveness)))
}

// ClassifyRiskLevel returns a human-readable risk level for a given score.
func ClassifyRiskLevel(score int) string {
	switch {
	case score >= 20:
		return "critical"
	case score >= 15:
		return "high"
	case score >= 10:
		return "medium"
	case score >= 5:
		return "low"
	default:
		return "info"
	}
}

// RiskHeatMap counts risks by level.
func RiskHeatMap(risks []Risk) map[string]int {
	counts := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
		"info":     0,
	}
	for _, r := range risks {
		level := ClassifyRiskLevel(r.InherentScore)
		counts[level]++
	}
	return counts
}

var validTreatments = map[string]bool{
	"accept":   true,
	"mitigate": true,
	"transfer": true,
	"avoid":    true,
}

// ValidateTreatment checks that treatment is one of the allowed values.
func ValidateTreatment(treatment string) error {
	if !validTreatments[treatment] {
		return fmt.Errorf("invalid treatment %q: must be accept, mitigate, transfer, or avoid", treatment)
	}
	return nil
}

// IsExceptionExpired returns true if the exception's ExpiresAt is before now.
func IsExceptionExpired(e Exception) bool {
	return e.ExpiresAt.Before(time.Now())
}

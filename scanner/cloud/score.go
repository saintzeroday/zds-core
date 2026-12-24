package cloud

// m365CategoryWeights defines how much each category contributes to the overall score.
var m365CategoryWeights = map[string]float64{
	"identity":      0.40,
	"email":         0.35,
	"collaboration": 0.25,
}

// WeightedScore computes a weighted score using category weights.
// This is an alternative to the simple deduction-based score for reporting.
func WeightedScore(catScores map[string]int) int {
	total := 0.0
	for cat, weight := range m365CategoryWeights {
		score, ok := catScores[cat]
		if !ok || score < 0 || score > 100 {
			return -1
		}
		total += float64(score) * weight
	}
	return int(total)
}

package edrshield

import "math"

// emaAlpha is the smoothing factor for exponential moving average.
// With alpha=0.067, it takes ~30 data points to reach ~87% weight on observed data.
const emaAlpha = 0.067

// UpdateBaseline applies EMA smoothing to the agent's event rate baseline.
func UpdateBaseline(bl *AgentBaseline, observedRate float64) {
	if bl.EventCount == 0 {
		bl.AvgEventRate = observedRate
	} else {
		bl.AvgEventRate = emaAlpha*observedRate + (1-emaAlpha)*bl.AvgEventRate
	}
	bl.EventCount++
}

// BaselineDeviation computes a 0-100 deviation score between current rate and baseline.
// Returns 0 if the rate matches the baseline, 100 if the rate is zero (or near-zero)
// compared to a healthy baseline.
func BaselineDeviation(baseline, current float64) float64 {
	if baseline <= 0 {
		return 0
	}
	ratio := current / baseline
	if ratio >= 1 {
		return 0
	}
	// Map 0-1 ratio to 100-0 deviation score
	score := (1 - ratio) * 100
	return math.Min(score, 100)
}

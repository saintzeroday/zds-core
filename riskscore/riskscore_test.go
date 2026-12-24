package riskscore

import (
	"math"
	"testing"
)

func TestCalculateMaxRisk(t *testing.T) {
	input := RiskInput{
		CVSSScore:         10.0,
		EPSSScore:         1.0,
		InKEV:            true,
		ExploitAvail:     true,
		AssetCriticality:  "critical",
		IsInternetFacing: true,
		NetworkZone:       "dmz",
		ThreatIntelMatch:  true,
		ThreatActorKnown: true,
		InAttackPath:      true,
		AttackPathToTier0: true,
	}

	rs := Calculate(input)

	if rs.CompositeScore < 99.0 {
		t.Errorf("Calculate(max) = %v, want >= 99.0", rs.CompositeScore)
	}
	if rs.RiskTier != "critical" {
		t.Errorf("Calculate(max).RiskTier = %v, want critical", rs.RiskTier)
	}
}

func TestCalculateMinRisk(t *testing.T) {
	input := RiskInput{}

	rs := Calculate(input)

	if rs.CompositeScore != 0 {
		t.Errorf("Calculate(min) = %v, want 0", rs.CompositeScore)
	}
	if rs.RiskTier != "info" {
		t.Errorf("Calculate(min).RiskTier = %v, want info", rs.RiskTier)
	}
}

func TestCalculateKEVBoost(t *testing.T) {
	base := RiskInput{
		CVSSScore:        7.0,
		AssetCriticality: "high",
	}
	withKEV := base
	withKEV.InKEV = true

	scoreBase := Calculate(base)
	scoreKEV := Calculate(withKEV)

	if scoreKEV.CompositeScore <= scoreBase.CompositeScore {
		t.Errorf("KEV score %v should be higher than base %v", scoreKEV.CompositeScore, scoreBase.CompositeScore)
	}
	if scoreKEV.KEVComponent != WeightKEV {
		t.Errorf("KEVComponent = %v, want %v", scoreKEV.KEVComponent, WeightKEV)
	}
}

func TestCalculateEPSSImpact(t *testing.T) {
	lowEPSS := RiskInput{
		CVSSScore:        5.0,
		EPSSScore:        0.1,
		AssetCriticality: "medium",
	}
	highEPSS := lowEPSS
	highEPSS.EPSSScore = 0.9

	scoreLow := Calculate(lowEPSS)
	scoreHigh := Calculate(highEPSS)

	if scoreHigh.CompositeScore <= scoreLow.CompositeScore {
		t.Errorf("high EPSS score %v should be higher than low EPSS %v", scoreHigh.CompositeScore, scoreLow.CompositeScore)
	}
}

func TestCalculateAssetCriticality(t *testing.T) {
	critical := RiskInput{
		CVSSScore:        5.0,
		AssetCriticality: "critical",
	}
	low := RiskInput{
		CVSSScore:        5.0,
		AssetCriticality: "low",
	}

	scoreCritical := Calculate(critical)
	scoreLow := Calculate(low)

	if scoreCritical.CompositeScore <= scoreLow.CompositeScore {
		t.Errorf("critical asset score %v should be higher than low asset %v", scoreCritical.CompositeScore, scoreLow.CompositeScore)
	}
	if scoreCritical.AssetComponent != WeightAsset {
		t.Errorf("AssetComponent(critical) = %v, want %v", scoreCritical.AssetComponent, WeightAsset)
	}
	if scoreLow.AssetComponent != WeightAsset*0.25 {
		t.Errorf("AssetComponent(low) = %v, want %v", scoreLow.AssetComponent, WeightAsset*0.25)
	}
}

func TestCalculateInternetFacing(t *testing.T) {
	internal := RiskInput{
		CVSSScore:        5.0,
		AssetCriticality: "medium",
		NetworkZone:      "internal",
	}
	facing := RiskInput{
		CVSSScore:        5.0,
		AssetCriticality: "medium",
		IsInternetFacing: true,
		NetworkZone:      "dmz",
	}

	scoreInternal := Calculate(internal)
	scoreFacing := Calculate(facing)

	if scoreFacing.CompositeScore <= scoreInternal.CompositeScore {
		t.Errorf("internet-facing score %v should be higher than internal %v", scoreFacing.CompositeScore, scoreInternal.CompositeScore)
	}
}

func TestCalculateThreatIntel(t *testing.T) {
	noIntel := RiskInput{
		CVSSScore:        5.0,
		AssetCriticality: "medium",
	}
	withIntel := noIntel
	withIntel.ThreatIntelMatch = true
	withIntel.ThreatActorKnown = true

	scoreNo := Calculate(noIntel)
	scoreWith := Calculate(withIntel)

	if scoreWith.CompositeScore <= scoreNo.CompositeScore {
		t.Errorf("threat intel score %v should be higher than no intel %v", scoreWith.CompositeScore, scoreNo.CompositeScore)
	}
	if scoreWith.ThreatIntelComponent != WeightThreatIntel {
		t.Errorf("ThreatIntelComponent = %v, want %v", scoreWith.ThreatIntelComponent, WeightThreatIntel)
	}
}

func TestClassifyTier(t *testing.T) {
	tests := []struct {
		name  string
		score float64
		want  string
	}{
		{"zero", 0, "info"},
		{"info_boundary", 19.9, "info"},
		{"low_boundary", 20, "low"},
		{"low_mid", 30, "low"},
		{"medium_boundary", 40, "medium"},
		{"medium_mid", 50, "medium"},
		{"high_boundary", 60, "high"},
		{"high_mid", 70, "high"},
		{"critical_boundary", 80, "critical"},
		{"critical_mid", 90, "critical"},
		{"max", 100, "critical"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ClassifyTier(tt.score)
			if got != tt.want {
				t.Errorf("ClassifyTier(%v) = %v, want %v", tt.score, got, tt.want)
			}
		})
	}
}

func TestPrioritize(t *testing.T) {
	scores := []RiskScore{
		{CompositeScore: 30},
		{CompositeScore: 90},
		{CompositeScore: 60},
	}

	sorted := Prioritize(scores)

	// Original should be unchanged
	if scores[0].CompositeScore != 30 {
		t.Errorf("Prioritize mutated original slice")
	}

	if len(sorted) != 3 {
		t.Errorf("Prioritize returned %d items, want 3", len(sorted))
	}
	if sorted[0].CompositeScore != 90 {
		t.Errorf("Prioritize[0] = %v, want 90", sorted[0].CompositeScore)
	}
	if sorted[1].CompositeScore != 60 {
		t.Errorf("Prioritize[1] = %v, want 60", sorted[1].CompositeScore)
	}
	if sorted[2].CompositeScore != 30 {
		t.Errorf("Prioritize[2] = %v, want 30", sorted[2].CompositeScore)
	}
}

func TestComponentWeights(t *testing.T) {
	// Max input should produce components at or below their weight caps.
	input := RiskInput{
		CVSSScore:         10.0,
		EPSSScore:         1.0,
		InKEV:            true,
		ExploitAvail:     true,
		AssetCriticality:  "critical",
		IsInternetFacing: true,
		NetworkZone:       "dmz",
		ThreatIntelMatch:  true,
		ThreatActorKnown: true,
		InAttackPath:      true,
		AttackPathToTier0: true,
	}

	rs := Calculate(input)

	checks := []struct {
		name  string
		value float64
		max   float64
	}{
		{"CVSSComponent", rs.CVSSComponent, WeightCVSS},
		{"EPSSComponent", rs.EPSSComponent, WeightEPSS},
		{"KEVComponent", rs.KEVComponent, WeightKEV},
		{"AssetComponent", rs.AssetComponent, WeightAsset},
		{"ExposureComponent", rs.ExposureComponent, WeightExposure},
		{"ThreatIntelComponent", rs.ThreatIntelComponent, WeightThreatIntel},
	}

	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			if c.value < 0 {
				t.Errorf("%s = %v, want >= 0", c.name, c.value)
			}
			if c.value > c.max+1e-9 {
				t.Errorf("%s = %v, want <= %v", c.name, c.value, c.max)
			}
		})
	}

	// Composite should not exceed 100
	if rs.CompositeScore > 100+1e-9 {
		t.Errorf("CompositeScore = %v, want <= 100", rs.CompositeScore)
	}

	// Verify CalculatedAt is set
	if rs.CalculatedAt.IsZero() {
		t.Errorf("CalculatedAt is zero, expected a timestamp")
	}

	// Verify weight constants sum to 100
	weightSum := WeightCVSS + WeightEPSS + WeightKEV + WeightAsset + WeightExposure + WeightThreatIntel
	if math.Abs(weightSum-100.0) > 1e-9 {
		t.Errorf("weight sum = %v, want 100", weightSum)
	}
}

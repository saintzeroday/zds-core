// Package riskscore computes a composite 0-100 risk score for a finding from
// six weighted components: CVSS, EPSS, KEV/exploit availability, asset
// criticality, exposure, and threat intel. The score replaces raw CVSS as the
// remediation-prioritization signal so internet-facing, exploited, or
// attack-path findings rise above merely high-CVSS ones.
//
// Entry points: Calculate (input -> score), ClassifyTier (score -> tier band),
// Prioritize (sort a batch descending).
//
// Invariant: the six Weight* constants sum to 100, so a maxed-out input yields
// 100. Exposure and threat-intel components are additive and individually capped
// at their weight; adjust the per-factor fractions there, not the cap.
//
// Where to look if it breaks: weight constants and the component math in
// Calculate; tier thresholds in ClassifyTier.
package riskscore

import (
	"math"
	"sort"
	"time"
)

// RiskInput contains all factors used to compute a composite risk score.
type RiskInput struct {
	// Vulnerability factors
	CVSSScore    float64 // 0-10
	EPSSScore    float64 // 0-1 (probability)
	InKEV        bool    // CISA Known Exploited Vulnerability
	ExploitAvail bool    // exploit publicly available

	// Asset factors
	AssetCriticality string // "critical", "high", "medium", "low"
	IsInternetFacing bool
	NetworkZone      string // "dmz", "internal", "guest", "management"

	// Threat intel factors
	ThreatIntelMatch bool // IOC match found
	ThreatActorKnown bool // attributed to known threat actor

	// Attack path factors
	InAttackPath      bool // finding is on a known attack path
	AttackPathToTier0 bool // path leads to Tier-0 asset
}

// RiskScore is the computed result.
type RiskScore struct {
	CompositeScore       float64 // 0-100
	RiskTier             string  // "critical", "high", "medium", "low", "info"
	CVSSComponent        float64 // 0-25 (weighted CVSS contribution)
	EPSSComponent        float64 // 0-20
	KEVComponent         float64 // 0-15
	AssetComponent       float64 // 0-15
	ExposureComponent    float64 // 0-15
	ThreatIntelComponent float64 // 0-10
	CalculatedAt         time.Time
}

// Weights for each component (must sum to 100 for the max).
const (
	WeightCVSS        = 25.0
	WeightEPSS        = 20.0
	WeightKEV         = 15.0
	WeightAsset       = 15.0
	WeightExposure    = 15.0
	WeightThreatIntel = 10.0
)

// Calculate computes a composite risk score from the given input factors.
func Calculate(input RiskInput) RiskScore {
	var rs RiskScore
	rs.CalculatedAt = time.Now()

	// CVSS component: normalize 0-10 to 0-WeightCVSS
	rs.CVSSComponent = (input.CVSSScore / 10.0) * WeightCVSS

	// EPSS component: already 0-1, scale to weight
	rs.EPSSComponent = input.EPSSScore * WeightEPSS

	// KEV component: KEV gets full weight, exploit-available gets half
	switch {
	case input.InKEV:
		rs.KEVComponent = WeightKEV
	case input.ExploitAvail:
		rs.KEVComponent = WeightKEV * 0.5
	default:
		rs.KEVComponent = 0
	}

	// Asset criticality component
	switch input.AssetCriticality {
	case "critical":
		rs.AssetComponent = WeightAsset
	case "high":
		rs.AssetComponent = WeightAsset * 0.75
	case "medium":
		rs.AssetComponent = WeightAsset * 0.5
	case "low":
		rs.AssetComponent = WeightAsset * 0.25
	default:
		rs.AssetComponent = 0
	}

	// Exposure component: additive factors, capped at weight
	exposure := 0.0
	if input.IsInternetFacing {
		exposure += WeightExposure * 0.4
	}
	if input.NetworkZone == "dmz" {
		exposure += WeightExposure * 0.3
	}
	if input.InAttackPath {
		exposure += WeightExposure * 0.3
	}
	if input.AttackPathToTier0 {
		exposure += WeightExposure * 0.2
	}
	rs.ExposureComponent = math.Min(exposure, WeightExposure)

	// Threat intel component: additive, capped
	ti := 0.0
	if input.ThreatIntelMatch {
		ti += WeightThreatIntel * 0.6
	}
	if input.ThreatActorKnown {
		ti += WeightThreatIntel * 0.4
	}
	rs.ThreatIntelComponent = math.Min(ti, WeightThreatIntel)

	// Composite score: sum all components, cap at 100
	composite := rs.CVSSComponent + rs.EPSSComponent + rs.KEVComponent +
		rs.AssetComponent + rs.ExposureComponent + rs.ThreatIntelComponent
	rs.CompositeScore = math.Min(composite, 100.0)

	rs.RiskTier = ClassifyTier(rs.CompositeScore)

	return rs
}

// ClassifyTier returns the risk tier for a given composite score.
func ClassifyTier(score float64) string {
	switch {
	case score >= 80:
		return "critical"
	case score >= 60:
		return "high"
	case score >= 40:
		return "medium"
	case score >= 20:
		return "low"
	default:
		return "info"
	}
}

// Prioritize returns a new slice of RiskScores sorted descending by CompositeScore.
func Prioritize(scores []RiskScore) []RiskScore {
	out := make([]RiskScore, len(scores))
	copy(out, scores)
	sort.Slice(out, func(i, j int) bool {
		return out[i].CompositeScore > out[j].CompositeScore
	})
	return out
}

// tier0.go implements Tier-0 (crown jewel) asset classification and posture scoring.
//
// Tier-0 assets are the most critical infrastructure components that, if compromised,
// would give an attacker full domain control or access to all data. These include
// domain controllers, hypervisors (ESXi/vCenter), backup servers (Veeam), and
// PKI infrastructure (ADCS/certificate authorities).
//
// Classification: nodes are auto-classified as Tier-0 based on keyword matching
// in their services and tags arrays against a predefined indicator list.
//
// Posture scoring (0-100, higher is better):
//   - Start at 100
//   - -25 per internet-exposed Tier-0 asset (max -50)
//   - -10 per vulnerability on Tier-0 assets (max -30)
//   - -15 per weak auth path to Tier-0 (max -20)
//
// Recommendations are generated based on which penalties were applied.
package attackpath

import (
	"strings"
	"time"
)

// Tier0Posture represents the security posture of tier-0 (crown jewel) assets.
type Tier0Posture struct {
	TenantID        int64     `json:"tenant_id"`
	Score           int       `json:"score"`
	AssetCount      int       `json:"asset_count"`
	ExposedCount    int       `json:"exposed_count"`
	WeakAuthCount   int       `json:"weak_auth_count"`
	VulnCount       int       `json:"vuln_count"`
	Recommendations []string  `json:"recommendations"`
	AnalyzedAt      time.Time `json:"analyzed_at"`
}

// tier0Indicators maps service/tag keywords to tier-0 classification.
var tier0Indicators = []string{
	"domain controller",
	"dc",
	"hypervisor",
	"esxi",
	"vcenter",
	"backup",
	"veeam",
	"pki",
	"certificate authority",
	"adcs",
	"ca",
}

// ClassifyTier0 auto-classifies tier-0 crown jewel assets based on
// tags and services. Modifies nodes in place.
func ClassifyTier0(g *Graph) {
	g.mu.Lock()
	defer g.mu.Unlock()

	for _, node := range g.nodes {
		if isTier0(node) {
			node.TierLevel = Tier0
			node.Criticality = "critical"
		}
	}
}

// isTier0 checks whether a node matches tier-0 indicators.
func isTier0(node *AssetNode) bool {
	// check services
	for _, svc := range node.Services {
		lower := strings.ToLower(svc)
		for _, indicator := range tier0Indicators {
			if strings.Contains(lower, indicator) {
				return true
			}
		}
	}
	// check tags
	for _, tag := range node.Tags {
		lower := strings.ToLower(tag)
		for _, indicator := range tier0Indicators {
			if strings.Contains(lower, indicator) {
				return true
			}
		}
	}
	return false
}

// ComputeTier0Posture scores tier-0 asset security posture from 0-100.
// Higher is better.
func ComputeTier0Posture(g *Graph, tenantID int64) *Tier0Posture {
	g.mu.RLock()
	defer g.mu.RUnlock()

	posture := &Tier0Posture{
		TenantID:   tenantID,
		AnalyzedAt: time.Now(),
	}

	var tier0Nodes []*AssetNode
	for _, node := range g.nodes {
		if node.TierLevel == Tier0 {
			tier0Nodes = append(tier0Nodes, node)
		}
	}

	posture.AssetCount = len(tier0Nodes)
	if posture.AssetCount == 0 {
		posture.Score = 100
		return posture
	}

	for _, node := range tier0Nodes {
		if node.InternetFacing {
			posture.ExposedCount++
		}
		if len(node.Vulnerabilities) > 0 {
			posture.VulnCount += len(node.Vulnerabilities)
		}
		// weak auth: check for credential or can_auth edges
		for _, edge := range g.edges {
			if edge.TargetID == node.ID && (edge.EdgeType == EdgeCredential || edge.EdgeType == EdgeCanAuth) {
				posture.WeakAuthCount++
				break
			}
		}
	}

	// scoring: start at 100, deduct for issues
	score := 100

	// deduct 25 points per exposed tier-0 asset (max 50)
	exposedPenalty := posture.ExposedCount * 25
	if exposedPenalty > 50 {
		exposedPenalty = 50
	}
	score -= exposedPenalty

	// deduct 10 points per vulnerability (max 30)
	vulnPenalty := posture.VulnCount * 10
	if vulnPenalty > 30 {
		vulnPenalty = 30
	}
	score -= vulnPenalty

	// deduct 15 points per weak auth path (max 20)
	authPenalty := posture.WeakAuthCount * 15
	if authPenalty > 20 {
		authPenalty = 20
	}
	score -= authPenalty

	if score < 0 {
		score = 0
	}
	posture.Score = score

	// recommendations
	if posture.ExposedCount > 0 {
		posture.Recommendations = append(posture.Recommendations, "remove internet exposure from tier-0 assets")
	}
	if posture.VulnCount > 0 {
		posture.Recommendations = append(posture.Recommendations, "patch vulnerabilities on tier-0 assets immediately")
	}
	if posture.WeakAuthCount > 0 {
		posture.Recommendations = append(posture.Recommendations, "enforce strong authentication for tier-0 access")
	}

	return posture
}

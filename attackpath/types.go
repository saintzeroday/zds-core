// Package attackpath implements attack path analysis through directed graph
// traversal, identifying how an attacker could chain vulnerabilities and
// misconfigurations to reach critical assets from internet-facing entry points.
//
// Architecture:
//   - Graph: directed graph of AssetNodes connected by AssetEdges (network, credential,
//     lateral movement, trust, auth, escalation, cred dump, admin, group membership)
//   - Analyzer: runs depth-limited DFS from internet-facing nodes to critical nodes,
//     producing scored AttackPaths with MITRE ATT&CK technique mapping
//   - Tier-0: auto-classifies crown jewel assets (domain controllers, hypervisors,
//     backup servers, PKI) and scores their security posture (0-100)
//   - Remediation: maps edge types to prioritized remediation actions
//
// The analysis flow:
//  1. Build graph from DB assets, findings, and AD scan results
//  2. ClassifyTier0() to identify crown jewels
//  3. Analyzer.FindPaths() runs DFS to discover all paths
//  4. Each path gets risk-scored, MITRE-mapped, and likelihood/impact rated
//  5. ComputePathRemediations() generates actionable fix recommendations
package attackpath

import "time"

// NodeType classifies a node in the attack graph.
type NodeType string

const (
	NodeAsset     NodeType = "asset"
	NodeIdentity  NodeType = "identity"
	NodeRole      NodeType = "role"
	NodePrivilege NodeType = "privilege"
	NodeSecret    NodeType = "secret"
)

// TierLevel represents AD tiering classification.
type TierLevel string

const (
	TierNone TierLevel = ""
	Tier0    TierLevel = "tier0"
	Tier1    TierLevel = "tier1"
	Tier2    TierLevel = "tier2"
)

// EdgeType classifies a relationship between nodes.
type EdgeType string

const (
	EdgeNetwork      EdgeType = "network"
	EdgeCredential   EdgeType = "credential"
	EdgeTrust        EdgeType = "trust"
	EdgeLateral      EdgeType = "lateral"
	EdgeCanAuth      EdgeType = "can_auth"
	EdgeCanEscalate  EdgeType = "can_escalate"
	EdgeCanDumpCreds EdgeType = "can_dump_creds"
	EdgeCanAdmin     EdgeType = "can_admin"
	EdgeMemberOf     EdgeType = "member_of"
)

// AssetNode represents a node in the attack graph.
type AssetNode struct {
	ID              string   `json:"id"`
	OrgID           string   `json:"org_id"`
	Hostname        string   `json:"hostname"`
	IPAddress       string   `json:"ip_address"`
	NodeType        NodeType `json:"node_type"`
	TierLevel       TierLevel `json:"tier_level"`
	Services        []string `json:"services"`
	Tags            []string `json:"tags"`
	Criticality     string   `json:"criticality"`
	InternetFacing  bool     `json:"internet_facing"`
	Vulnerabilities []string `json:"vulnerabilities"`
}

// AssetEdge represents a directed edge in the attack graph.
type AssetEdge struct {
	SourceID   string   `json:"source_id"`
	TargetID   string   `json:"target_id"`
	EdgeType   EdgeType `json:"edge_type"`
	Label      string   `json:"label"`
	Confidence float64  `json:"confidence"`
	Validated  bool     `json:"validated"`
}

// ATTCKTechnique maps to a MITRE ATT&CK technique.
type ATTCKTechnique struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tactic string `json:"tactic"`
}

// AttackStep represents one hop in an attack path.
type AttackStep struct {
	StepNumber  int            `json:"step_number"`
	AssetID     string         `json:"asset_id"`
	Hostname    string         `json:"hostname"`
	Action      string         `json:"action"`
	Severity    string         `json:"severity"`
	CVEID       string         `json:"cve_id"`
	Technique   ATTCKTechnique `json:"technique"`
	RiskScore   float64        `json:"risk_score"`
	Remediation string         `json:"remediation"`
	Confidence  float64        `json:"confidence"`
}

// AttackPath represents a complete attack path from entry to target.
type AttackPath struct {
	ID         int64        `json:"id"`
	TenantID   int64        `json:"tenant_id"`
	Name       string       `json:"name"`
	Steps      []AttackStep `json:"steps"`
	TotalRisk  float64      `json:"total_risk"`
	Likelihood string       `json:"likelihood"`
	Impact     string       `json:"impact"`
	EntryPoint string       `json:"entry_point"`
	Target     string       `json:"target"`
	Kind       string       `json:"kind"` // RoutePrimary or RouteAlternate
	AnalyzedAt time.Time    `json:"analyzed_at"`
}

// AnalysisResult holds the full output of an attack path analysis.
type AnalysisResult struct {
	ID             int64         `json:"id"`
	TenantID       int64         `json:"tenant_id"`
	Paths          []AttackPath  `json:"paths"`
	TotalPaths     int           `json:"total_paths"`
	CriticalPaths  int           `json:"critical_paths"`
	AssetsAtRisk   int           `json:"assets_at_risk"`
	TopEntryPoints []string      `json:"top_entry_points"`
	// Truncated reports that a bound was hit and more routes may exist;
	// TruncationReasons names the bounds (Trunc* constants).
	Truncated         bool     `json:"truncated"`
	TruncationReasons []string `json:"truncation_reasons,omitempty"`
	// ReachablePairs counts (entry, critical target) pairs connected within
	// the depth limit; CoveredPairs have at least one route in Paths and
	// OmittedPairs were left out by the primary-route cap.
	ReachablePairs   int `json:"reachable_pairs"`
	CoveredPairs     int `json:"covered_pairs"`
	OmittedPairs     int `json:"omitted_pairs"`
	ReachableTargets int `json:"reachable_targets"` // distinct critical targets reachable from any entry
	AnalyzedAt     time.Time     `json:"analyzed_at"`
	Duration       time.Duration `json:"duration"`
}

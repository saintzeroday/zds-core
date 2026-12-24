// remediation.go maps attack path edge types to prioritized remediation actions.
//
// Each edge type (network, credential, lateral, trust, etc.) has a default
// remediation with action description, priority (1=highest), and effort estimate.
// ComputePathRemediations filters edges to only those connecting nodes in the
// path and deduplicates by edge type (one recommendation per type, not per edge).
package attackpath

// EdgeRemediation recommends a fix for a specific edge in an attack path.
type EdgeRemediation struct {
	Action      string `json:"action"`
	Description string `json:"description"`
	Priority    int    `json:"priority"`
	Effort      string `json:"effort"`
}

// edgeRemediationMap provides default remediations per edge type.
var edgeRemediationMap = map[EdgeType]EdgeRemediation{
	EdgeCredential: {
		Action:      "rotate credentials",
		Description: "rotate all credentials associated with this path and enforce MFA",
		Priority:    1,
		Effort:      "low",
	},
	EdgeNetwork: {
		Action:      "segment network",
		Description: "implement network segmentation to isolate this path",
		Priority:    2,
		Effort:      "medium",
	},
	EdgeLateral: {
		Action:      "restrict lateral movement",
		Description: "disable unnecessary remote services and enforce least privilege",
		Priority:    1,
		Effort:      "medium",
	},
	EdgeTrust: {
		Action:      "review trust relationships",
		Description: "audit and remove unnecessary trust relationships",
		Priority:    2,
		Effort:      "medium",
	},
	EdgeCanAuth: {
		Action:      "enforce strong authentication",
		Description: "require MFA and remove shared credentials",
		Priority:    1,
		Effort:      "low",
	},
	EdgeCanEscalate: {
		Action:      "remove escalation path",
		Description: "revoke unnecessary privileges and apply least privilege",
		Priority:    1,
		Effort:      "medium",
	},
	EdgeCanDumpCreds: {
		Action:      "protect credential stores",
		Description: "enable credential guard and restrict debug privileges",
		Priority:    1,
		Effort:      "medium",
	},
	EdgeCanAdmin: {
		Action:      "restrict admin access",
		Description: "remove unnecessary admin rights and implement PAM",
		Priority:    1,
		Effort:      "high",
	},
	EdgeMemberOf: {
		Action:      "review group membership",
		Description: "audit group memberships and remove unnecessary privileged group access",
		Priority:    2,
		Effort:      "low",
	},
}

// ComputePathRemediations maps edges in a path to remediation actions.
func ComputePathRemediations(path *AttackPath, edges []*AssetEdge) []EdgeRemediation {
	if path == nil || len(path.Steps) < 2 {
		return nil
	}

	// build set of step asset IDs for quick lookup
	stepIDs := make(map[string]bool, len(path.Steps))
	for _, s := range path.Steps {
		stepIDs[s.AssetID] = true
	}

	seen := make(map[EdgeType]bool)
	var remediations []EdgeRemediation

	for _, e := range edges {
		// only consider edges that connect nodes in this path
		if !stepIDs[e.SourceID] || !stepIDs[e.TargetID] {
			continue
		}
		if seen[e.EdgeType] {
			continue
		}
		seen[e.EdgeType] = true

		if r, ok := edgeRemediationMap[e.EdgeType]; ok {
			remediations = append(remediations, r)
		}
	}

	return remediations
}

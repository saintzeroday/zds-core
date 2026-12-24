package redteam

import "strings"

// TechniqueGap represents an ATT&CK technique with no matching detection rule.
type TechniqueGap struct {
	TechniqueID   string   `json:"technique_id"`
	TechniqueName string   `json:"technique_name"`
	Tactic        string   `json:"tactic"`
	UsedByActors  []string `json:"used_by_actors"`
	Priority      string   `json:"priority"` // "critical", "high", "medium", "low"
}

// RuleMitreIDs is a minimal representation of a detection rule's MITRE coverage.
type RuleMitreIDs struct {
	RuleName string
	MitreIDs []string
}

// DetectionGaps finds ATT&CK techniques that have no matching detection rule.
func DetectionGaps(techniques []AttackCoverage, rules []RuleMitreIDs, actors []ThreatActor) []TechniqueGap {
	// Build set of all MITRE IDs covered by rules
	covered := make(map[string]bool)
	for _, r := range rules {
		for _, id := range r.MitreIDs {
			covered[id] = true
		}
	}

	var gaps []TechniqueGap
	for _, tech := range techniques {
		if covered[tech.TechniqueID] {
			continue
		}
		// Check parent technique (T1059.001 -> T1059)
		parentID := tech.TechniqueID
		if idx := strings.LastIndex(parentID, "."); idx > 0 {
			parentID = parentID[:idx]
		}
		if covered[parentID] {
			continue
		}

		// Find which actors use this technique
		actorNames := actorNamesForTechnique(tech.TechniqueID, actors)

		priority := "low"
		if len(actorNames) >= 3 {
			priority = "critical"
		} else if len(actorNames) >= 2 {
			priority = "high"
		} else if len(actorNames) >= 1 {
			priority = "medium"
		}

		gaps = append(gaps, TechniqueGap{
			TechniqueID:   tech.TechniqueID,
			TechniqueName: tech.TechniqueName,
			Tactic:        tech.Tactic,
			UsedByActors:  actorNames,
			Priority:      priority,
		})
	}
	return gaps
}

func actorNamesForTechnique(techID string, actors []ThreatActor) []string {
	var names []string
	for _, a := range actors {
		for _, t := range a.TechniqueIDs {
			if t == techID {
				names = append(names, a.Name)
				break
			}
		}
	}
	return names
}

// ActorDetectionScore calculates what percentage of an actor's TTPs have detection rules.
func ActorDetectionScore(actor ThreatActor, rules []RuleMitreIDs) float64 {
	if len(actor.TechniqueIDs) == 0 {
		return 0
	}
	covered := make(map[string]bool)
	for _, r := range rules {
		for _, id := range r.MitreIDs {
			covered[id] = true
		}
	}

	detected := 0
	for _, techID := range actor.TechniqueIDs {
		if covered[techID] {
			detected++
			continue
		}
		// Check parent
		if idx := strings.LastIndex(techID, "."); idx > 0 {
			if covered[techID[:idx]] {
				detected++
			}
		}
	}
	return (float64(detected) / float64(len(actor.TechniqueIDs))) * 100
}

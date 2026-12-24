package casemgmt

import "time"

// validTransitions maps each status to its allowed next statuses.
var validTransitions = map[string]map[string]bool{
	"open": {
		"investigating":   true,
		"pending_action":  true,
		"resolved":        true,
		"closed":          true,
	},
	"investigating": {
		"pending_action": true,
		"resolved":       true,
		"closed":         true,
	},
	"pending_action": {
		"investigating": true,
		"resolved":      true,
		"closed":        true,
	},
	"resolved": {
		"closed":        true,
		"investigating": true,
	},
	"closed": {
		"investigating": true,
	},
}

// ValidStatuses returns all valid case statuses.
func ValidStatuses() []string {
	return []string{"open", "investigating", "pending_action", "resolved", "closed"}
}

// ValidTransition returns true if the transition from one status to another is allowed.
func ValidTransition(from, to string) bool {
	targets, ok := validTransitions[from]
	if !ok {
		return false
	}
	return targets[to]
}

// ValidCategories returns all valid case categories.
func ValidCategories() []string {
	return []string{"security_incident", "vulnerability", "compliance", "investigation", "threat_hunt"}
}

// ValidPriorities returns all valid priority values.
func ValidPriorities() []int {
	return []int{1, 2, 3, 4, 5}
}

// IsSLABreached returns true if the case has an SLA due date that is past
// and the case is not yet resolved or closed.
func IsSLABreached(c Case) bool {
	if c.SLADueDate == nil {
		return false
	}
	if c.Status == "resolved" || c.Status == "closed" {
		return false
	}
	return time.Now().After(*c.SLADueDate)
}

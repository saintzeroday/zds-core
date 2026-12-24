package diamond

import "time"

// Kill chain phases (unified across Mandiant Attack Lifecycle, Kill Chain,
// MITRE ATT&CK, and the Diamond Model).
const (
	PhaseRecon           = "reconnaissance"
	PhaseWeaponize       = "weaponization"
	PhaseDeliver         = "delivery"
	PhaseExploit         = "exploitation"
	PhaseInstall         = "installation"
	PhaseC2              = "command-and-control"
	PhaseAction          = "actions-on-objectives"
	PhaseLateralMovement = "lateral-movement"
	PhasePersistence     = "persistence"
	PhaseExfiltration    = "exfiltration"
	PhaseImpact          = "impact"
)

// AllPhases returns every kill chain phase in order.
func AllPhases() []string {
	return []string{
		PhaseRecon, PhaseWeaponize, PhaseDeliver, PhaseExploit,
		PhaseInstall, PhaseC2, PhaseAction, PhaseLateralMovement,
		PhasePersistence, PhaseExfiltration, PhaseImpact,
	}
}

// tacticToPhase maps MITRE ATT&CK tactic IDs to kill chain phases.
var tacticToPhase = map[string]string{
	"reconnaissance":       PhaseRecon,
	"resource-development": PhaseWeaponize,
	"initial-access":       PhaseDeliver,
	"execution":            PhaseExploit,
	"persistence":          PhasePersistence,
	"privilege-escalation": PhaseExploit,
	"defense-evasion":      PhaseInstall,
	"credential-access":    PhaseLateralMovement,
	"discovery":            PhaseRecon,
	"lateral-movement":     PhaseLateralMovement,
	"collection":           PhaseAction,
	"command-and-control":  PhaseC2,
	"exfiltration":         PhaseExfiltration,
	"impact":               PhaseImpact,
}

// PhaseForTactic returns the kill chain phase for a MITRE ATT&CK tactic.
func PhaseForTactic(tactic string) string {
	if p, ok := tacticToPhase[tactic]; ok {
		return p
	}
	return ""
}

// TacticsForPhase returns all MITRE tactics that map to a given phase.
func TacticsForPhase(phase string) []string {
	var out []string
	for tactic, p := range tacticToPhase {
		if p == phase {
			out = append(out, tactic)
		}
	}
	return out
}

// DiamondEvent represents a single event in the Diamond Model.
// Each event ties a specific adversary action (capability used against a victim
// via infrastructure) to a kill chain phase and MITRE ATT&CK techniques.
type DiamondEvent struct {
	ID             int64     `json:"id"`
	TenantID       int64     `json:"tenant_id"`
	ThreadID       int64     `json:"thread_id"`
	Timestamp      time.Time `json:"timestamp"`
	Phase          string    `json:"phase"`
	Adversary      string    `json:"adversary"`
	Infrastructure string    `json:"infrastructure"`
	Capability     string    `json:"capability"`
	Victim         string    `json:"victim"`
	TechniqueIDs   []string  `json:"technique_ids"`
	SourceType     string    `json:"source_type"`
	SourceID       int64     `json:"source_id"`
	Confidence     float64   `json:"confidence"`
	Notes          string    `json:"notes"`
	CreatedBy      string    `json:"created_by"`
	CreatedAt      time.Time `json:"created_at"`
}

// Valid source types for DiamondEvent.SourceType.
const (
	SourceFinding    = "finding"
	SourceEDRAlert   = "edr_alert"
	SourceITDRAlert  = "itdr_alert"
	SourceIncident   = "incident"
	SourceADResult   = "ad_result"
	SourceAttackPath = "attackpath"
)

// ActivityThread groups chronologically related DiamondEvents that may
// represent a single adversary campaign or intrusion.
type ActivityThread struct {
	ID          int64     `json:"id"`
	TenantID    int64     `json:"tenant_id"`
	Name        string    `json:"name"`
	Adversary   string    `json:"adversary"`
	Campaign    string    `json:"campaign"`
	Status      string    `json:"status"`
	Confidence  float64   `json:"confidence"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	IncidentIDs []int64   `json:"incident_ids"`
	EventCount  int       `json:"event_count"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Valid thread statuses.
const (
	StatusActive    = "active"
	StatusContained = "contained"
	StatusResolved  = "resolved"
)

// ValidThreadStatus returns true if s is a valid thread status.
func ValidThreadStatus(s string) bool {
	return s == StatusActive || s == StatusContained || s == StatusResolved
}

// CoverageEntry describes ZDS detection capability for a MITRE technique.
type CoverageEntry struct {
	TechniqueID string `json:"technique_id"`
	Name        string `json:"name"`
	Tactic      string `json:"tactic"`
	Phase       string `json:"phase"`
	Source      string `json:"source"` // "ad_scanner", "edr", "itdr", "attackpath", "m365"
}

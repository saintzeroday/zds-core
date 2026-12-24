// Package diamond models adversary activity using the Diamond Model. Each
// DiamondEvent ties an adversary, capability, infrastructure, and victim to a
// unified kill chain Phase and a set of MITRE ATT&CK technique IDs;
// ActivityThreads group related events into a campaign timeline. The Builder
// (this file) is the primary entry point: its FromEDRAlert/FromFinding/
// FromITDRAlert/FromADResult/FromAttackPathSteps methods translate the various
// ZDS data sources (the edr, itdr, scanner, and threatintel packages) into
// normalized DiamondEvents. Phase assignment flows through PhaseForTechnique →
// PhaseForTactic, backed by the techniqueCatalog in mitre.go, which is also the
// authoritative list of what ZDS can detect (AllDetectableTechniques feeds
// coverage views). TechniqueEnricher (enricher.go) is the only piece that
// touches the store package. If an event lands in the wrong phase, look at the
// tacticToPhase map in types.go and the catalog entry in mitre.go.
package diamond

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/saintzeroday/zds-core/edr"
	"github.com/saintzeroday/zds-core/itdr"
	"github.com/saintzeroday/zds-core/scanner"
	"github.com/saintzeroday/zds-core/threatintel"
)

// Builder constructs DiamondEvents from ZDS data sources.
type Builder struct{}

// NewBuilder creates a new Builder.
func NewBuilder() *Builder {
	return &Builder{}
}

// FromEDRAlert creates a DiamondEvent from a normalized EDR alert.
func (b *Builder) FromEDRAlert(tenantID int64, alert edr.NormalizedAlert, hostname, ip string) DiamondEvent {
	phase := ""
	if len(alert.MITREIDs) > 0 {
		phase = PhaseForTechnique(alert.MITREIDs[0])
	}
	if phase == "" {
		phase = PhaseExploit
	}

	confidence := 0.7
	switch alert.Severity {
	case "critical":
		confidence = 0.9
	case "high":
		confidence = 0.8
	case "medium":
		confidence = 0.6
	case "low":
		confidence = 0.5
	}

	return DiamondEvent{
		TenantID:       tenantID,
		Timestamp:      alert.Timestamp,
		Phase:          phase,
		Adversary:      "unknown",
		Infrastructure: ip,
		Capability:     alert.Title,
		Victim:         hostname,
		TechniqueIDs:   alert.MITREIDs,
		SourceType:     SourceEDRAlert,
		Confidence:     confidence,
		Notes:          alert.Description,
		CreatedBy:      "auto",
		CreatedAt:      time.Now(),
	}
}

// FromFinding creates a DiamondEvent from a finding with enrichment data.
func (b *Builder) FromFinding(tenantID int64, title, severity, cveID, assetIP, hostname string, findingID int64, enrichment *threatintel.EnrichmentResult) DiamondEvent {
	phase := PhaseExploit
	var techniques []string
	adversary := "unknown"

	if enrichment != nil {
		techniques = enrichment.Techniques
		if len(enrichment.ThreatActors) > 0 {
			adversary = enrichment.ThreatActors[0]
		}
		if len(techniques) > 0 {
			if p := PhaseForTechnique(techniques[0]); p != "" {
				phase = p
			}
		}
	}

	confidence := 0.6
	switch severity {
	case "critical":
		confidence = 0.9
	case "high":
		confidence = 0.8
	case "medium":
		confidence = 0.6
	}

	capability := title
	if cveID != "" {
		capability = fmt.Sprintf("%s (%s)", title, cveID)
	}

	return DiamondEvent{
		TenantID:       tenantID,
		Timestamp:      time.Now(),
		Phase:          phase,
		Adversary:      adversary,
		Infrastructure: assetIP,
		Capability:     capability,
		Victim:         hostname,
		TechniqueIDs:   techniques,
		SourceType:     SourceFinding,
		SourceID:       findingID,
		Confidence:     confidence,
		CreatedBy:      "auto",
		CreatedAt:      time.Now(),
	}
}

// FromITDRAlert creates a DiamondEvent from an identity threat alert.
func (b *Builder) FromITDRAlert(tenantID int64, alert itdr.IdentityAlert) DiamondEvent {
	phase := PhaseLateralMovement
	var techniques []string

	switch alert.ThreatType {
	case itdr.ThreatBruteForce:
		phase = PhaseDeliver
		techniques = []string{"T1110.001"}
	case itdr.ThreatCredentialSpray:
		phase = PhaseDeliver
		techniques = []string{"T1110.003"}
	case itdr.ThreatImpossibleTravel:
		phase = PhaseLateralMovement
		techniques = []string{"T1078"}
	case itdr.ThreatPrivilegeEscalation:
		phase = PhaseExploit
		techniques = []string{"T1548"}
	case itdr.ThreatServiceAccountAbuse:
		phase = PhaseLateralMovement
		techniques = []string{"T1078.002"}
	case itdr.ThreatMFABypass:
		phase = PhaseDeliver
		techniques = []string{"T1556"}
	case itdr.ThreatKerberoasting:
		phase = PhaseLateralMovement
		techniques = []string{"T1558.003"}
	case itdr.ThreatGoldenTicket:
		phase = PhasePersistence
		techniques = []string{"T1558.001"}
	case itdr.ThreatOAuthAbuse:
		phase = PhaseLateralMovement
		techniques = []string{"T1528"}
	}

	confidence := alert.RiskScore / 100.0
	if confidence > 1.0 {
		confidence = 1.0
	}
	if confidence < 0.1 {
		confidence = 0.5
	}

	return DiamondEvent{
		TenantID:       tenantID,
		Timestamp:      alert.CreatedAt,
		Phase:          phase,
		Adversary:      "unknown",
		Infrastructure: "",
		Capability:     alert.ThreatType,
		Victim:         alert.UserID,
		TechniqueIDs:   techniques,
		SourceType:     SourceITDRAlert,
		SourceID:       alert.ID,
		Confidence:     confidence,
		Notes:          alert.Description,
		CreatedBy:      "auto",
		CreatedAt:      time.Now(),
	}
}

// FromADResult creates DiamondEvents from AD scan check results (one per failed check).
func (b *Builder) FromADResult(tenantID int64, result scanner.ADCheckResult, server string) DiamondEvent {
	phase := PhaseExploit
	if len(result.MITREIDs) > 0 {
		if p := PhaseForTechnique(result.MITREIDs[0]); p != "" {
			phase = p
		}
	}

	confidence := 0.8
	switch result.Severity {
	case "critical":
		confidence = 0.95
	case "high":
		confidence = 0.85
	case "medium":
		confidence = 0.7
	}

	return DiamondEvent{
		TenantID:       tenantID,
		Timestamp:      time.Now(),
		Phase:          phase,
		Adversary:      "unknown",
		Infrastructure: server,
		Capability:     result.Title,
		Victim:         server,
		TechniqueIDs:   result.MITREIDs,
		SourceType:     SourceADResult,
		Confidence:     confidence,
		Notes:          result.Evidence,
		CreatedBy:      "auto",
		CreatedAt:      time.Now(),
	}
}

// FromAttackPathSteps creates DiamondEvents from attack path steps.
// Returns one event per step.
func (b *Builder) FromAttackPathSteps(tenantID int64, steps []struct {
	Hostname  string
	Action    string
	Severity  string
	Technique struct {
		ID     string
		Name   string
		Tactic string
	}
	RiskScore float64
}) []DiamondEvent {
	var events []DiamondEvent
	for _, step := range steps {
		phase := PhaseExploit
		var techniques []string
		if step.Technique.ID != "" {
			techniques = []string{step.Technique.ID}
			if p := PhaseForTechnique(step.Technique.ID); p != "" {
				phase = p
			}
		}

		confidence := 0.7
		if step.RiskScore >= 7.5 {
			confidence = 0.9
		} else if step.RiskScore >= 5.0 {
			confidence = 0.8
		}

		events = append(events, DiamondEvent{
			TenantID:       tenantID,
			Timestamp:      time.Now(),
			Phase:          phase,
			Adversary:      "unknown",
			Infrastructure: "",
			Capability:     step.Action,
			Victim:         step.Hostname,
			TechniqueIDs:   techniques,
			SourceType:     SourceAttackPath,
			Confidence:     confidence,
			Notes:          fmt.Sprintf("risk score: %.1f", step.RiskScore),
			CreatedBy:      "auto",
			CreatedAt:      time.Now(),
		})
	}
	return events
}

// MarshalTechniqueIDs converts a slice of technique IDs to a JSON string for storage.
func MarshalTechniqueIDs(ids []string) string {
	if len(ids) == 0 {
		return "[]"
	}
	data, err := json.Marshal(ids)
	if err != nil {
		return "[]"
	}
	return string(data)
}

// UnmarshalTechniqueIDs parses a JSON string of technique IDs.
func UnmarshalTechniqueIDs(raw string) []string {
	if raw == "" || raw == "[]" {
		return nil
	}
	var ids []string
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return nil
	}
	return ids
}

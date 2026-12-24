package diamond

import (
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/edr"
	"github.com/saintzeroday/zds-core/itdr"
	"github.com/saintzeroday/zds-core/scanner"
)

func TestFromEDRAlert(t *testing.T) {
	b := NewBuilder()
	alert := edr.NormalizedAlert{
		ExternalID:  "alert-1",
		EndpointID:  "ep-1",
		Timestamp:   time.Now(),
		Severity:    "high",
		Title:       "Malware detected",
		Description: "Trojan found on disk",
		Category:    "malware",
		MITREIDs:    []string{"T1190"},
	}

	ev := b.FromEDRAlert(1, alert, "srv01", "10.0.0.1")

	if ev.SourceType != SourceEDRAlert {
		t.Errorf("SourceType = %q, want %q", ev.SourceType, SourceEDRAlert)
	}
	if ev.Phase != PhaseDeliver {
		t.Errorf("Phase = %q, want %q", ev.Phase, PhaseDeliver)
	}
	if ev.Victim != "srv01" {
		t.Errorf("Victim = %q, want srv01", ev.Victim)
	}
	if ev.Infrastructure != "10.0.0.1" {
		t.Errorf("Infrastructure = %q, want 10.0.0.1", ev.Infrastructure)
	}
	if ev.Confidence < 0.7 {
		t.Errorf("Confidence = %f, want >= 0.7", ev.Confidence)
	}
	if len(ev.TechniqueIDs) != 1 || ev.TechniqueIDs[0] != "T1190" {
		t.Errorf("TechniqueIDs = %v, want [T1190]", ev.TechniqueIDs)
	}
}

func TestFromEDRAlertNoMITRE(t *testing.T) {
	b := NewBuilder()
	alert := edr.NormalizedAlert{
		Timestamp: time.Now(),
		Severity:  "medium",
		Title:     "Policy violation",
	}

	ev := b.FromEDRAlert(1, alert, "ws01", "10.0.0.5")
	if ev.Phase != PhaseExploit {
		t.Errorf("Phase = %q, want %q (default)", ev.Phase, PhaseExploit)
	}
}

func TestFromITDRAlert(t *testing.T) {
	b := NewBuilder()

	tests := []struct {
		name      string
		threat    string
		wantPhase string
	}{
		{"brute_force", itdr.ThreatBruteForce, PhaseDeliver},
		{"credential_spray", itdr.ThreatCredentialSpray, PhaseDeliver},
		{"impossible_travel", itdr.ThreatImpossibleTravel, PhaseLateralMovement},
		{"privilege_escalation", itdr.ThreatPrivilegeEscalation, PhaseExploit},
		{"kerberoasting", itdr.ThreatKerberoasting, PhaseLateralMovement},
		{"golden_ticket", itdr.ThreatGoldenTicket, PhasePersistence},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alert := itdr.IdentityAlert{
				ID:         1,
				TenantID:   1,
				UserID:     "user1",
				ThreatType: tt.threat,
				Severity:   "high",
				RiskScore:  80,
				CreatedAt:  time.Now(),
			}
			ev := b.FromITDRAlert(1, alert)
			if ev.Phase != tt.wantPhase {
				t.Errorf("FromITDRAlert(%s) Phase = %q, want %q", tt.threat, ev.Phase, tt.wantPhase)
			}
			if ev.SourceType != SourceITDRAlert {
				t.Errorf("SourceType = %q, want %q", ev.SourceType, SourceITDRAlert)
			}
		})
	}
}

func TestFromADResult(t *testing.T) {
	b := NewBuilder()
	result := scanner.ADCheckResult{
		Title:    "Kerberoastable accounts",
		Status:   "fail",
		Severity: "high",
		Evidence: "3 accounts with SPN set",
		MITREIDs: []string{"T1558.003"},
	}

	ev := b.FromADResult(1, result, "dc01.corp.local")

	if ev.SourceType != SourceADResult {
		t.Errorf("SourceType = %q, want %q", ev.SourceType, SourceADResult)
	}
	if ev.Phase != PhaseLateralMovement {
		t.Errorf("Phase = %q, want %q", ev.Phase, PhaseLateralMovement)
	}
	if ev.Victim != "dc01.corp.local" {
		t.Errorf("Victim = %q, want dc01.corp.local", ev.Victim)
	}
}

func TestFromAttackPathSteps(t *testing.T) {
	b := NewBuilder()
	steps := []struct {
		Hostname  string
		Action    string
		Severity  string
		Technique struct {
			ID     string
			Name   string
			Tactic string
		}
		RiskScore float64
	}{
		{
			Hostname: "web01",
			Action:   "exploit",
			Severity: "critical",
			Technique: struct {
				ID     string
				Name   string
				Tactic string
			}{ID: "T1190", Name: "Exploit Public-Facing Application", Tactic: "initial-access"},
			RiskScore: 10.0,
		},
		{
			Hostname: "db01",
			Action:   "lateral",
			Severity: "high",
			Technique: struct {
				ID     string
				Name   string
				Tactic string
			}{ID: "T1021", Name: "Remote Services", Tactic: "lateral-movement"},
			RiskScore: 7.5,
		},
	}

	events := b.FromAttackPathSteps(1, steps)
	if len(events) != 2 {
		t.Fatalf("FromAttackPathSteps() returned %d events, want 2", len(events))
	}
	if events[0].Phase != PhaseDeliver {
		t.Errorf("step 0 Phase = %q, want %q", events[0].Phase, PhaseDeliver)
	}
	if events[1].Phase != PhaseLateralMovement {
		t.Errorf("step 1 Phase = %q, want %q", events[1].Phase, PhaseLateralMovement)
	}
}

func TestMarshalUnmarshalTechniqueIDs(t *testing.T) {
	tests := []struct {
		name string
		ids  []string
	}{
		{"empty", nil},
		{"single", []string{"T1190"}},
		{"multiple", []string{"T1190", "T1021", "T1078"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := MarshalTechniqueIDs(tt.ids)
			got := UnmarshalTechniqueIDs(raw)
			if len(tt.ids) == 0 {
				if len(got) != 0 {
					t.Errorf("round-trip empty: got %v", got)
				}
				return
			}
			if len(got) != len(tt.ids) {
				t.Errorf("round-trip %v: got %v", tt.ids, got)
				return
			}
			for i := range tt.ids {
				if got[i] != tt.ids[i] {
					t.Errorf("round-trip [%d] = %q, want %q", i, got[i], tt.ids[i])
				}
			}
		})
	}
}

func TestUnmarshalTechniqueIDsInvalid(t *testing.T) {
	got := UnmarshalTechniqueIDs("not json")
	if got != nil {
		t.Errorf("UnmarshalTechniqueIDs(invalid) = %v, want nil", got)
	}
}

func TestFromFindingWithEnrichment(t *testing.T) {
	b := NewBuilder()
	ev := b.FromFinding(1, "CVE-2021-44228", "critical", "CVE-2021-44228", "10.0.0.5", "app01", 42, nil)

	if ev.SourceType != SourceFinding {
		t.Errorf("SourceType = %q, want %q", ev.SourceType, SourceFinding)
	}
	if ev.SourceID != 42 {
		t.Errorf("SourceID = %d, want 42", ev.SourceID)
	}
	if ev.Adversary != "unknown" {
		t.Errorf("Adversary = %q, want unknown", ev.Adversary)
	}
}

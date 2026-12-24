package sentinel

import (
	"strings"
	"testing"
	"time"
)

func TestSwarmCoordinatorCorrelationIsolationAndStormDefense(t *testing.T) {
	makeReport := func(t *testing.T, agentID, host, verdict, sev string, flags []string) TriageReport {
		t.Helper()
		return TriageReport{
			SchemaVersion:      1,
			AgentID:            agentID,
			Hostname:           host,
			EvidenceSHA256:     strings.Repeat("b", 64),
			Authorization:      AuthorizationNoGrant,
			FinalTier:          TierLocal,
			FinalModel:         "Qwen4-35B-A3B-Q4_K_M",
			Verdict:            verdict,
			Severity:           sev,
			Confidence:         0.93,
			MITRETechniques:    []string{"T1059.004"},
			Summary:            "Detected suspicious reverse shell activity",
			DeterministicFlags: flags,
		}
	}

	t.Run("multi-host attacker swarm triggers correlated campaign", func(t *testing.T) {
		coord := NewSwarmCoordinator(0)

		// Agent 1 sees reverse shell port 4444 -> elevates fleet and emits bulletin.
		d1, err := coord.IngestReport(1, makeReport(t, "agent-1", "web-01", "malicious", "critical", []string{"exposed_port:4444:common_reverse_shell:nc"}))
		if err != nil {
			t.Fatalf("IngestReport(agent-1): %v", err)
		}
		if d1.Bulletin == nil || d1.Posture != PostureElevated || d1.CampaignTriggered != nil {
			t.Errorf("agent-1 decision = %+v, want elevated bulletin without campaign yet", d1)
		}

		// Agent 2 in the SAME tenant confirms same indicator -> triggers SWARM_CAMPAIGN_DETECTED.
		d2, err := coord.IngestReport(1, makeReport(t, "agent-2", "web-02", "malicious", "critical", []string{"exposed_port:4444:common_reverse_shell:nc"}))
		if err != nil {
			t.Fatalf("IngestReport(agent-2): %v", err)
		}
		if d2.CampaignTriggered == nil {
			t.Fatalf("expected correlated campaign after 2nd host reported same IOC")
		}
		if d2.Posture != PostureCampaign {
			t.Errorf("posture = %q, want %q", d2.Posture, PostureCampaign)
		}
		if d2.CampaignTriggered.Authorization != AuthorizationNoGrant {
			t.Errorf("campaign authorization = %q, want %q", d2.CampaignTriggered.Authorization, AuthorizationNoGrant)
		}
		if len(d2.CampaignTriggered.AffectedAgents) != 2 {
			t.Errorf("affected agents = %v, want 2", d2.CampaignTriggered.AffectedAgents)
		}

		// Tenant 2 must remain 100% isolated (normal posture, zero leaked bulletins).
		st2 := coord.Status(2)
		if st2.Posture != PostureNormal || len(st2.ActiveBulletins) != 0 || len(st2.ActiveCampaigns) != 0 {
			t.Errorf("tenant 2 leaked tenant 1 swarm state: %+v", st2)
		}
	})

	t.Run("storm limiter blocks compromised agent flooding siblings", func(t *testing.T) {
		coord := NewSwarmCoordinator(10 * time.Second)
		rep := makeReport(t, "noisy-agent", "host-9", "suspicious", "high", []string{"exposed_port:22:ssh:sshd"})

		d1, err := coord.IngestReport(1, rep)
		if err != nil || d1.Bulletin == nil {
			t.Fatalf("first report failed: %v %+v", err, d1)
		}
		d2, err := coord.IngestReport(1, rep)
		if err != nil {
			t.Fatalf("second report err: %v", err)
		}
		if !d2.RateLimited || d2.Bulletin != nil {
			t.Errorf("expected rate-limited second burst, got %+v", d2)
		}
		st := coord.Status(1)
		if st.StormsBlocked != 1 {
			t.Errorf("StormsBlocked = %d, want 1", st.StormsBlocked)
		}
	})

	t.Run("forged authorization rejected fail-closed", func(t *testing.T) {
		coord := NewSwarmCoordinator(0)
		bad := makeReport(t, "evil-agent", "host-x", "malicious", "critical", nil)
		bad.Authorization = "execute_kill"
		if _, err := coord.IngestReport(1, bad); err == nil {
			t.Errorf("expected forged authorization to fail validation")
		}
	})
}

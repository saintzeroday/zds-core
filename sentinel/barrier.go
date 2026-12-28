package sentinel

import (
	"fmt"
	"os"
	"strings"
)

// ContainmentBarrierConfig defines Robotarium-style Control Barrier Function (CBF)
// invariants that prevent an attacker from tricking the defensive swarm into
// self-DoSing critical infrastructure or locking down the entire fleet at once.
type ContainmentBarrierConfig struct {
	MaxFleetFraction float64             // max fraction of fleet allowed in one containment (default 0.25 when fleet >= 4)
	MinQuorumTrust   float64             // minimum Byzantine-weighted quorum trust required (default 1.5)
	ProtectedAgents  map[string]struct{} // agent IDs or hostnames shielded from automated swarm containment
}

// DefaultBarrierConfig returns conservative production safety barrier bounds.
// Set ZDS_SENTINEL_PROTECTED_HOSTS to a comma-separated list of agent IDs or
// hostnames that must be shielded from fleet-wide containment.
func DefaultBarrierConfig() ContainmentBarrierConfig {
	protected := map[string]struct{}{}
	if raw := strings.TrimSpace(os.Getenv("ZDS_SENTINEL_PROTECTED_HOSTS")); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			if v := strings.TrimSpace(item); v != "" {
				protected[v] = struct{}{}
				protected[strings.ToLower(v)] = struct{}{}
			}
		}
	}
	return ContainmentBarrierConfig{
		MaxFleetFraction: 0.25,
		MinQuorumTrust:   1.5,
		ProtectedAgents:  protected,
	}
}

// BarrierVerdict is the deterministic control-barrier evaluation result.
type BarrierVerdict struct {
	Allowed    bool     `json:"allowed"`
	Violations []string `json:"violations,omitempty"`
}

// EvaluateContainmentBarrier enforces mathematical blast-radius, protected-asset,
// and Byzantine quorum invariants before allowing fleet-wide containment.
func EvaluateContainmentBarrier(
	cfg ContainmentBarrierConfig,
	campaign CorrelatedCampaign,
	totalTenantAgents int,
	affectedHostnames []string,
) BarrierVerdict {
	if cfg.MaxFleetFraction <= 0 || cfg.MaxFleetFraction > 1 {
		cfg.MaxFleetFraction = 0.25
	}
	if cfg.MinQuorumTrust <= 0 {
		cfg.MinQuorumTrust = 1.5
	}

	var violations []string
	if campaign.Authorization != AuthorizationNoGrant {
		violations = append(violations, "campaign_authorization_invariant_violated")
	}
	if len(campaign.AffectedAgents) == 0 {
		violations = append(violations, "no_affected_agents")
	}

	// 1. Blast-radius self-DoS barrier (applies whenever fleet has >= 4 hosts).
	if totalTenantAgents >= 4 {
		fraction := float64(len(campaign.AffectedAgents)) / float64(totalTenantAgents)
		if fraction > cfg.MaxFleetFraction {
			violations = append(violations, fmt.Sprintf(
				"max_fleet_fraction_exceeded:%.2f_gt_%.2f", fraction, cfg.MaxFleetFraction,
			))
		}
	}

	// 2. Byzantine quorum trust barrier.
	if campaign.QuorumTrust > 0 && campaign.QuorumTrust < cfg.MinQuorumTrust {
		violations = append(violations, fmt.Sprintf(
			"insufficient_byzantine_quorum_trust:%.2f_lt_%.2f", campaign.QuorumTrust, cfg.MinQuorumTrust,
		))
	}

	// 3. Protected critical infrastructure barrier (DCs, core servers, DBs).
	for _, aid := range campaign.AffectedAgents {
		if _, blocked := cfg.ProtectedAgents[aid]; blocked {
			violations = append(violations, "protected_agent_in_scope:"+aid)
		}
	}
	for _, host := range affectedHostnames {
		low := strings.ToLower(strings.TrimSpace(host))
		if _, blocked := cfg.ProtectedAgents[host]; blocked {
			violations = append(violations, "protected_host_in_scope:"+host)
		} else if _, blockedLow := cfg.ProtectedAgents[low]; blockedLow {
			violations = append(violations, "protected_host_in_scope:"+low)
		}
	}

	return BarrierVerdict{
		Allowed:    len(violations) == 0,
		Violations: violations,
	}
}

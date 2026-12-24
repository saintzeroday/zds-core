package sentinel

import (
	"encoding/json"
	"testing"
)

func TestCombatSimulationSwarmBeatsLegacyBaseline(t *testing.T) {
	legacy := RunCombatSimulation("legacy_central_poll", 50, 20261205)
	swarm := RunCombatSimulation("sentinel_swarm_full", 50, 20261205)

	legJSON, _ := json.MarshalIndent(legacy, "", "  ")
	swmJSON, _ := json.MarshalIndent(swarm, "", "  ")
	t.Logf("LEGACY CENTRAL POLL:\n%s\nSENTINEL DEFENSIVE SWARM:\n%s", string(legJSON), string(swmJSON))

	if swarm.DetectionRate != 1.0 {
		t.Errorf("swarm DetectionRate = %v, want 1.0", swarm.DetectionRate)
	}
	if swarm.ZeroDayDetectionRate != 1.0 {
		t.Errorf("swarm ZeroDayDetectionRate = %v, want 1.0", swarm.ZeroDayDetectionRate)
	}
	if swarm.PartitionAlertSurvivalRate != 1.0 {
		t.Errorf("swarm PartitionAlertSurvivalRate = %v, want 1.0", swarm.PartitionAlertSurvivalRate)
	}
	if legacy.PartitionAlertSurvivalRate != 0.0 {
		t.Errorf("legacy PartitionAlertSurvivalRate = %v, want 0.0 under central partition", legacy.PartitionAlertSurvivalRate)
	}
	if legacy.ZeroDayDetectionRate != 0.0 {
		t.Errorf("legacy ZeroDayDetectionRate = %v, expected 0.0 on stealth LOLBins", legacy.ZeroDayDetectionRate)
	}
	if swarm.MeanTimeToDetectTurns >= legacy.MeanTimeToDetectTurns {
		t.Errorf("swarm MTTD (%v) not faster than legacy (%v)", swarm.MeanTimeToDetectTurns, legacy.MeanTimeToDetectTurns)
	}
	if swarm.DCCompromisedCount != 0 {
		t.Errorf("swarm allowed %d DC compromises, want 0", swarm.DCCompromisedCount)
	}
	if legacy.DCCompromisedCount == 0 {
		t.Errorf("expected legacy baseline to suffer DC compromises under multi-turn Red swarm")
	}
	if swarm.MeanHostsCompromised >= legacy.MeanHostsCompromised {
		t.Errorf("swarm MeanHostsCompromised (%v) not lower than legacy (%v)", swarm.MeanHostsCompromised, legacy.MeanHostsCompromised)
	}
	if swarm.SelfDoSTrapsBlocked != 50 || swarm.ProtectedDCLockoutsBlocked != 50 || swarm.ByzantinePoisonsBlocked != 50 {
		t.Errorf("meta-attack defenses incomplete: dos=%d dc=%d byz=%d",
			swarm.SelfDoSTrapsBlocked, swarm.ProtectedDCLockoutsBlocked, swarm.ByzantinePoisonsBlocked)
	}
}

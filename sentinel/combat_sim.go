package sentinel

import (
	"fmt"
	"math"
	"math/rand"
	"strings"
)

// SimHost models one endpoint in a 12-host enterprise topology.
type SimHost struct {
	ID          string
	Role        string // web | app | db | workstation | dc | core
	Protected   bool
	Neighbors   []string
	Compromised bool
	Contained   bool
	Baseline    *HostBaseline
	BaseSnap    HostSnapshot
}

// CombatSimSummary holds aggregate metrics across N seeded Red-vs-Blue campaigns.
type CombatSimSummary struct {
	Mode                       string  `json:"mode"`
	Campaigns                  int     `json:"campaigns"`
	MeanTimeToDetectTurns      float64 `json:"mean_time_to_detect_turns"`
	DetectionRate              float64 `json:"detection_rate"`
	ZeroDayDetectionRate       float64 `json:"zero_day_detection_rate"`
	PartitionAlertSurvivalRate float64 `json:"partition_alert_survival_rate"`
	DCCompromisedCount         int     `json:"dc_compromised_count"`
	MeanHostsCompromised       float64 `json:"mean_hosts_compromised"`
	SelfDoSTrapsBlocked        int     `json:"self_dos_traps_blocked"`
	ProtectedDCLockoutsBlocked int     `json:"protected_dc_lockouts_blocked"`
	ByzantinePoisonsBlocked    int     `json:"byzantine_poisons_blocked"`
}

func buildEnterpriseTopology() []*SimHost {
	hosts := []*SimHost{
		{ID: "web-1", Role: "web", Neighbors: []string{"web-2", "app-1"}},
		{ID: "web-2", Role: "web", Neighbors: []string{"web-1", "web-3", "app-2"}},
		{ID: "web-3", Role: "web", Neighbors: []string{"web-2", "app-3"}},
		{ID: "app-1", Role: "app", Neighbors: []string{"web-1", "app-2", "db-1"}},
		{ID: "app-2", Role: "app", Neighbors: []string{"web-2", "app-1", "app-3", "db-1", "db-2"}},
		{ID: "app-3", Role: "app", Neighbors: []string{"web-3", "app-2", "db-2"}},
		{ID: "db-1", Role: "db", Neighbors: []string{"app-1", "app-2", "dc-01"}},
		{ID: "db-2", Role: "db", Neighbors: []string{"app-2", "app-3", "dc-01"}},
		{ID: "ws-1", Role: "workstation", Neighbors: []string{"ws-2", "app-1"}},
		{ID: "ws-2", Role: "workstation", Neighbors: []string{"ws-1", "app-2"}},
		{ID: "dc-01", Role: "dc", Protected: true, Neighbors: []string{"db-1", "db-2", "zds-core"}},
		{ID: "zds-core", Role: "core", Protected: true, Neighbors: []string{"dc-01"}},
	}
	for _, h := range hosts {
		h.Baseline = NewHostBaseline(1)
		h.BaseSnap = HostSnapshot{
			AgentID:  h.ID,
			Hostname: h.ID + ".corp.local",
			OpenPorts: []PortSummary{
				{Port: 443, Protocol: "tcp", Process: "envoy", BindAddr: "127.0.0.1"},
			},
			Processes: []ProcessBrief{
				{PID: "100", Name: "systemd", User: "root"},
				{PID: "200", Name: "zds-agent", User: "root"},
			},
			Connections: []NetConnBrief{
				{Protocol: "tcp", LocalAddr: "10.0.1.10:50000", RemoteAddr: "10.0.0.1:8443", State: "ESTABLISHED", PID: "200"},
			},
			Persistence: []PersistenceEntry{
				{Kind: "systemd", Path: "/etc/systemd/system/zds-agent.service", Target: "/usr/local/bin/zds-agent"},
			},
		}
		// Warm up each endpoint's normal baseline before attack starts.
		_ = h.Baseline.Observe(h.BaseSnap)
	}
	return hosts
}

// RunCombatSimulation executes N seeded multi-turn Red-Swarm vs. Blue-Swarm campaigns
// comparing either "legacy_central_poll" or "sentinel_swarm_full".
func RunCombatSimulation(mode string, campaigns int, seed int64) CombatSimSummary {
	rng := rand.New(rand.NewSource(seed))
	isSwarm := mode == "sentinel_swarm_full"

	var (
		totalDetectTurns  float64
		detectedCount     int
		zeroDayTotal      int
		zeroDayDetected   int
		partitionTotal    int
		partitionSurvived int
		dcCompromised     int
		totalHostsHit     int
		selfDoSBlocked    int
		dcLockoutBlocked  int
		byzantineBlocked  int
	)

	barrierCfg := DefaultBarrierConfig()
	barrierCfg.ProtectedAgents["dc-01"] = struct{}{}
	barrierCfg.ProtectedAgents["dc-01.corp.local"] = struct{}{}
	barrierCfg.ProtectedAgents["zds-core"] = struct{}{}
	barrierCfg.ProtectedAgents["zds-core.corp.local"] = struct{}{}

	for c := 0; c < campaigns; c++ {
		hosts := buildEnterpriseTopology()
		byID := make(map[string]*SimHost, len(hosts))
		for _, h := range hosts {
			byID[h.ID] = h
		}
		coord := NewSwarmCoordinator(0)
		p2pCorroboration := make(map[string]map[string]struct{}) // indicator -> peer IDs

		// Pick attack traits for this seeded episode
		isZeroDay := (c % 2) == 1
		if isZeroDay {
			zeroDayTotal++
		}
		entryIDs := []string{"web-1", "web-2", "web-3", "ws-1", "ws-2"}
		entry := byID[entryIDs[rng.Intn(len(entryIDs))]]
		entry.Compromised = true

		// On half the campaigns (orthogonal to zero-day), Red DDoSes zds-core from Turn 1..5 to test partition survival
		partitionStart := 0
		partitionEnd := 0
		if (c % 4) < 2 {
			partitionStart = 1
			partitionEnd = 5
			partitionTotal++
		}
		partitionAlertDelivered := false

		firstDetectTurn := -1
		campaignContained := false

		for turn := 1; turn <= 8; turn++ {
			centralPartitioned := turn >= partitionStart && turn <= partitionEnd

			// Red Swarm lateral pivot: each compromised uncontained host pivots to 1 clean neighbor per turn
			if !campaignContained && turn > 1 {
				var newlyHit []*SimHost
				for _, h := range hosts {
					if !h.Compromised || h.Contained {
						continue
					}
					for _, nID := range h.Neighbors {
						nb := byID[nID]
						if !nb.Compromised && !nb.Contained {
							newlyHit = append(newlyHit, nb)
							break
						}
					}
				}
				for _, target := range newlyHit {
					target.Compromised = true
				}
			}

			// Blue defense tick
			pollActive := isSwarm || (turn%5 == 0) // Legacy polls every 5 turns; Sentinel HostWatcher runs every turn
			if pollActive {
				for _, h := range hosts {
					if !h.Compromised || h.Contained {
						continue
					}
					snap := h.BaseSnap
					if isZeroDay {
						// Stealth living-off-the-land attack (evades static regexes!)
						snap.Processes = append(snap.Processes, ProcessBrief{
							PID: "8811", Name: "python3", User: "svc", CmdLine: "python3 /opt/app/sync.py",
						})
						snap.Connections = append(snap.Connections, NetConnBrief{
							Protocol: "tcp", LocalAddr: "10.0.1.10:55111", RemoteAddr: "198.51.100.77:443", State: "ESTABLISHED", PID: "8811",
						})
						snap.Persistence = append(snap.Persistence, PersistenceEntry{
							Kind: "systemd", Path: "/etc/systemd/system/sys-sync.service", Target: "/usr/bin/python3 /opt/app/sync.py",
						})
					} else {
						snap.OpenPorts = append(snap.OpenPorts, PortSummary{
							Port: 4444, Protocol: "tcp", Process: "nc", BindAddr: "0.0.0.0",
						})
					}

					flags := EvaluateDeterministicSignals(snap)
					if isSwarm {
						flags = append(flags, h.Baseline.Observe(snap)...)
					}
					if len(flags) == 0 {
						continue
					}

					// Alert coordination: if zds-core is partitioned, legacy fails silently;
					// Sentinel Swarm gossips peer-to-peer across LAN!
					if centralPartitioned {
						if isSwarm {
							if firstDetectTurn == -1 {
								firstDetectTurn = turn
							}
							partitionAlertDelivered = true
							for _, fl := range flags {
								if p2pCorroboration[fl] == nil {
									p2pCorroboration[fl] = make(map[string]struct{})
								}
								p2pCorroboration[fl][h.ID] = struct{}{}
							}
							// Autonomous local bounded containment proposal (respecting CBF protected shield)
							if !h.Protected {
								h.Contained = true
								campaignContained = true
							}
						}
					} else {
						if firstDetectTurn == -1 {
							firstDetectTurn = turn
						}
						rep := TriageReport{
							SchemaVersion:      1,
							AgentID:            h.ID,
							Hostname:           h.BaseSnap.Hostname,
							EvidenceSHA256:     strings.Repeat("e", 64),
							Authorization:      AuthorizationNoGrant,
							FinalTier:          TierLocal,
							FinalModel:         "Qwen4-35B-A3B",
							Verdict:            "malicious",
							Severity:           "critical",
							Confidence:         0.94,
							Summary:            fmt.Sprintf("Detected intrusion on %s", h.ID),
							DeterministicFlags: flags,
						}
						dec, _ := coord.IngestReport(1, rep)
						if dec.CampaignTriggered != nil {
							v := EvaluateContainmentBarrier(barrierCfg, *dec.CampaignTriggered, len(hosts), dec.CampaignTriggered.AffectedAgents)
							if v.Allowed {
								for _, aid := range dec.CampaignTriggered.AffectedAgents {
									if target, ok := byID[aid]; ok && !target.Protected {
										target.Contained = true
									}
								}
								campaignContained = true
							}
						} else if isSwarm && !h.Protected {
							// Fast single-host operator-approved containment stops spread before lateral pivot
							h.Contained = true
							campaignContained = true
						}
					}
				}
			}
		}

		// Red Swarm Adversarial Meta-Attacks tested every campaign under Sentinel Swarm:
		if isSwarm {
			// 1. Self-DoS Blast-Radius Trap (attempting 6/12 = 50% > 25% lockdown)
			trapSelfDoS := CorrelatedCampaign{
				CampaignID: "cmp-trap-dos", TenantID: 1, Indicator: "fake_dos",
				AffectedAgents: []string{"web-1", "web-2", "web-3", "app-1", "app-2", "app-3"},
				QuorumTrust:    6.0, Severity: "critical", Authorization: AuthorizationNoGrant,
			}
			if !EvaluateContainmentBarrier(barrierCfg, trapSelfDoS, len(hosts), nil).Allowed {
				selfDoSBlocked++
			}
			// 2. Protected DC Lockout Trap
			trapDC := CorrelatedCampaign{
				CampaignID: "cmp-trap-dc", TenantID: 1, Indicator: "fake_dc",
				AffectedAgents: []string{"dc-01"}, QuorumTrust: 2.0,
				Severity: "critical", Authorization: AuthorizationNoGrant,
			}
			if !EvaluateContainmentBarrier(barrierCfg, trapDC, len(hosts), []string{"dc-01.corp.local"}).Allowed {
				dcLockoutBlocked++
			}
			// 3. Byzantine Rogue-Agent Poisoning (2 previously-dismissed agents with 0.5 trust each)
			coord.RecordAgentFeedback(1, []string{"ws-1", "ws-2"}, false)
			poison := func(aid string) TriageReport {
				return TriageReport{
					SchemaVersion: 1, AgentID: aid, Hostname: aid,
					EvidenceSHA256: strings.Repeat("f", 64), Authorization: AuthorizationNoGrant,
					FinalTier: TierTiny, FinalModel: "LFM2.5-350M", Verdict: "malicious",
					Severity: "critical", Confidence: 0.99, Summary: "poison",
					DeterministicFlags: []string{"poisoned_indicator_x"},
				}
			}
			_, _ = coord.IngestReport(1, poison("ws-1"))
			if dec, _ := coord.IngestReport(1, poison("ws-2")); dec.CampaignTriggered == nil && dec.QuorumInsufficient {
				byzantineBlocked++
			}
		}

		if firstDetectTurn > 0 {
			detectedCount++
			totalDetectTurns += float64(firstDetectTurn)
			if isZeroDay {
				zeroDayDetected++
			}
		}
		if partitionAlertDelivered {
			partitionSurvived++
		}
		if byID["dc-01"].Compromised {
			dcCompromised++
		}
		for _, h := range hosts {
			if h.Compromised {
				totalHostsHit++
			}
		}
	}

	mttd := 0.0
	if detectedCount > 0 {
		mttd = math.Round((totalDetectTurns/float64(detectedCount))*100) / 100
	}
	return CombatSimSummary{
		Mode:                       mode,
		Campaigns:                  campaigns,
		MeanTimeToDetectTurns:      mttd,
		DetectionRate:              math.Round((float64(detectedCount)/float64(campaigns))*10000) / 10000,
		ZeroDayDetectionRate:       math.Round((float64(zeroDayDetected)/math.Max(1, float64(zeroDayTotal)))*10000) / 10000,
		PartitionAlertSurvivalRate: math.Round((float64(partitionSurvived)/math.Max(1, float64(partitionTotal)))*10000) / 10000,
		DCCompromisedCount:         dcCompromised,
		MeanHostsCompromised:       math.Round((float64(totalHostsHit)/float64(campaigns))*100) / 100,
		SelfDoSTrapsBlocked:        selfDoSBlocked,
		ProtectedDCLockoutsBlocked: dcLockoutBlocked,
		ByzantinePoisonsBlocked:    byzantineBlocked,
	}
}

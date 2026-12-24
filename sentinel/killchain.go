package sentinel

import (
	"net"
	"sort"
	"strings"
	"time"
)

// Ordered MITRE ATT&CK kill-chain tactics for polymorphic swarm correlation.
type killChainTactic struct {
	Name  string
	Order int
}

var killChainStages = []killChainTactic{
	{Name: "initial_access", Order: 0},
	{Name: "execution", Order: 1},
	{Name: "persistence", Order: 2},
	{Name: "defense_evasion", Order: 3},
	{Name: "credential_access", Order: 4},
	{Name: "discovery", Order: 5},
	{Name: "lateral_movement", Order: 6},
	{Name: "command_and_control", Order: 7},
	{Name: "impact", Order: 8},
}

var tacticOrderMap = map[string]int{
	"initial_access":      0,
	"execution":           1,
	"persistence":         2,
	"defense_evasion":     3,
	"credential_access":   4,
	"discovery":           5,
	"lateral_movement":    6,
	"command_and_control": 7,
	"impact":              8,
}

// AttackGraphNode represents one host-level kill-chain observation inside a tenant swarm.
type AttackGraphNode struct {
	AgentID    string   `json:"agent_id"`
	Hostname   string   `json:"hostname"`
	Stage      string   `json:"stage"`
	StageOrder int      `json:"stage_order"`
	Techniques []string `json:"techniques,omitempty"`
	Indicators []string `json:"indicators,omitempty"`
	ObservedAt string   `json:"observed_at"`
	observedTS time.Time
}

// AttackGraphEdge links a temporally preceding kill-chain stage on one host to a
// subsequent stage on another (or the same) host.
type AttackGraphEdge struct {
	FromAgentID string `json:"from_agent_id"`
	ToAgentID   string `json:"to_agent_id"`
	FromStage   string `json:"from_stage"`
	ToStage     string `json:"to_stage"`
	DeltaSec    int64  `json:"delta_sec"`
}

// PlaybookRecommendation is a strictly non-executing (no_grant) operator containment
// proposal automatically extracted from live telemetry and kill-chain evidence.
type PlaybookRecommendation struct {
	Action        string `json:"action"` // quarantine_file | block_ip | terminate_pid
	Target        string `json:"target"`
	Reason        string `json:"reason"`
	Authorization string `json:"authorization"` // always "no_grant"
}

// PolymorphicAttackGraph captures cross-host kill-chain progression even when an
// adversarial AI swarm mutates payloads, filenames, and IPs across endpoints.
type PolymorphicAttackGraph struct {
	TenantID           int64                    `json:"tenant_id"`
	PolymorphicActive  bool                     `json:"polymorphic_active"`
	StagesObserved     []string                 `json:"stages_observed"`
	PredictedNextStage string                   `json:"predicted_next_stage,omitempty"`
	AffectedAgents     []string                 `json:"affected_agents"`
	Nodes              []AttackGraphNode        `json:"nodes"`
	Edges              []AttackGraphEdge        `json:"edges"`
	Recommendations    []PlaybookRecommendation `json:"recommendations,omitempty"`
	Authorization      string                   `json:"authorization"`
}

// KillChainEngine correlates polymorphic multi-stage attacker behavior across hosts.
type KillChainEngine struct {
	window time.Duration
	nodes  map[int64][]AttackGraphNode // tenantID -> chronological observations
}

// NewKillChainEngine constructs a polymorphic kill-chain correlator.
func NewKillChainEngine(window time.Duration) *KillChainEngine {
	if window <= 0 {
		window = 30 * time.Minute
	}
	return &KillChainEngine{
		window: window,
		nodes:  make(map[int64][]AttackGraphNode),
	}
}

// ClassifyStages maps MITRE techniques and deterministic/behavioral/canary flags into
// ordered ATT&CK kill-chain tactics.
func ClassifyStages(techniques, indicators []string) []string {
	seen := make(map[string]struct{})
	add := func(stage string) {
		if _, ok := tacticOrderMap[stage]; ok {
			seen[stage] = struct{}{}
		}
	}

	for _, raw := range techniques {
		t := strings.ToUpper(strings.TrimSpace(raw))
		switch {
		case strings.HasPrefix(t, "T1190"), strings.HasPrefix(t, "T1133"), strings.HasPrefix(t, "T1566"):
			add("initial_access")
		case strings.HasPrefix(t, "T1059"), strings.HasPrefix(t, "T1105"), strings.HasPrefix(t, "T1204"):
			add("execution")
		case strings.HasPrefix(t, "T1543"), strings.HasPrefix(t, "T1053"), strings.HasPrefix(t, "T1098"):
			add("persistence")
		case strings.HasPrefix(t, "T1036"), strings.HasPrefix(t, "T1027"), strings.HasPrefix(t, "T1070"):
			add("defense_evasion")
		case strings.HasPrefix(t, "T1552"), strings.HasPrefix(t, "T1003"), strings.HasPrefix(t, "T1110"):
			add("credential_access")
		case strings.HasPrefix(t, "T1082"), strings.HasPrefix(t, "T1046"), strings.HasPrefix(t, "T1057"):
			add("discovery")
		case strings.HasPrefix(t, "T1021"), strings.HasPrefix(t, "T1570"), strings.HasPrefix(t, "T1080"):
			add("lateral_movement")
		case strings.HasPrefix(t, "T1071"), strings.HasPrefix(t, "T1095"), strings.HasPrefix(t, "T1572"):
			add("command_and_control")
		case strings.HasPrefix(t, "T1496"), strings.HasPrefix(t, "T1486"), strings.HasPrefix(t, "T1489"):
			add("impact")
		}
	}

	for _, raw := range indicators {
		low := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case strings.Contains(low, "canary_tripwire"):
			add("credential_access")
		case strings.Contains(low, "deception_honeyport"), strings.Contains(low, "discovery_burst"):
			add("discovery")
		case strings.Contains(low, "telemetry_prompt_injection"), strings.Contains(low, "tmp_exec"), strings.Contains(low, "dev_shm"):
			add("defense_evasion")
		case strings.Contains(low, "curl_pipe_shell"), strings.Contains(low, "bash_dev_tcp"),
			strings.Contains(low, "nc_exec"), strings.Contains(low, "python_reverse_shell"),
			strings.Contains(low, "base64_exec"), strings.Contains(low, "spawned_shell"):
			add("execution")
		case strings.Contains(low, "persistence"), strings.Contains(low, "launch_agent"),
			strings.Contains(low, "cron"), strings.Contains(low, "systemd"),
			strings.Contains(low, "authorized_keys"):
			add("persistence")
		case strings.Contains(low, "exposed_port:445"), strings.Contains(low, "exposed_port:22"),
			strings.Contains(low, "exposed_port:3389"), strings.Contains(low, "exposed_port:5900"):
			add("lateral_movement")
		case strings.Contains(low, "exposed_port:"):
			add("initial_access")
		case strings.Contains(low, "suspicious_outbound"), strings.Contains(low, "new_outbound_remote"),
			strings.Contains(low, "reverse_shell_port"), strings.Contains(low, "irc_c2_port"),
			strings.Contains(low, "behavioral_beacon"), strings.Contains(low, "unsigned_binary_external_socket"):
			add("command_and_control")
		case strings.Contains(low, "cryptominer"), strings.Contains(low, "xmrig"), strings.Contains(low, "mining_pool"):
			add("impact")
		}
	}

	stages := make([]string, 0, len(seen))
	for s := range seen {
		stages = append(stages, s)
	}
	sort.Slice(stages, func(i, j int) bool {
		return tacticOrderMap[stages[i]] < tacticOrderMap[stages[j]]
	})
	return stages
}

// ExtractPlaybookRecommendations parses deterministic flags for actionable, allowlisted
// operator containment targets (quarantine_file, block_ip, terminate_pid).
func ExtractPlaybookRecommendations(indicators []string) []PlaybookRecommendation {
	seen := make(map[string]struct{})
	var out []PlaybookRecommendation
	add := func(action, target, reason string) {
		target = strings.TrimSpace(target)
		if target == "" {
			return
		}
		key := action + "|" + target
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, PlaybookRecommendation{
			Action:        action,
			Target:        target,
			Reason:        reason,
			Authorization: AuthorizationNoGrant,
		})
	}

	for _, ind := range indicators {
		switch {
		case strings.HasPrefix(ind, "realtime_watch:persistence_created:"):
			path := strings.TrimPrefix(ind, "realtime_watch:persistence_created:")
			add(ActionQuarantineFile, path, "quarantine newly dropped persistence artifact")
		case strings.HasPrefix(ind, "realtime_watch:persistence_modified:"):
			path := strings.TrimPrefix(ind, "realtime_watch:persistence_modified:")
			add(ActionQuarantineFile, path, "quarantine modified persistence artifact")
		case strings.HasPrefix(ind, "suspicious_persistence:"):
			// Format: suspicious_persistence:<tag>:<kind>:<path>
			parts := strings.SplitN(ind, ":", 4)
			if len(parts) == 4 && strings.HasPrefix(parts[3], "/") {
				add(ActionQuarantineFile, parts[3], "quarantine suspicious persistence entry ("+parts[1]+")")
			}
		case strings.HasPrefix(ind, "suspicious_outbound:"):
			// Format: suspicious_outbound:<reason>:<host:port>:pid_<pid>
			rest := strings.TrimPrefix(ind, "suspicious_outbound:")
			if idx := strings.Index(rest, ":"); idx != -1 {
				reason := rest[:idx]
				after := rest[idx+1:]
				if pidIdx := strings.LastIndex(after, ":pid_"); pidIdx != -1 {
					remote := after[:pidIdx]
					pid := after[pidIdx+5:]
					if host, _, err := net.SplitHostPort(remote); err == nil && net.ParseIP(host) != nil {
						add(ActionBlockIP, host, "block suspicious outbound C2 egress ("+reason+")")
					}
					if pid != "" {
						add(ActionTerminatePID, pid, "terminate process maintaining suspicious outbound C2")
					}
				}
			}
		case strings.HasPrefix(ind, "baseline_drift:new_outbound_remote:"):
			remote := strings.TrimPrefix(ind, "baseline_drift:new_outbound_remote:")
			if host, _, err := net.SplitHostPort(remote); err == nil && net.ParseIP(host) != nil {
				add(ActionBlockIP, host, "block anomalous zero-day outbound destination")
			}
		case strings.HasPrefix(ind, "suspicious_process:"):
			// Format: suspicious_process:<tag>:<name>:pid_<pid>
			if pidIdx := strings.LastIndex(ind, ":pid_"); pidIdx != -1 {
				pid := ind[pidIdx+5:]
				if pid != "" {
					add(ActionTerminatePID, pid, "terminate suspicious process ("+ind[:pidIdx]+")")
				}
			}
		}
	}
	return out
}

// Observe records a non-benign triage report in the tenant's kill-chain graph and returns
// the updated PolymorphicAttackGraph.
func (k *KillChainEngine) Observe(tenantID int64, rep TriageReport, indicators []string, now time.Time) PolymorphicAttackGraph {
	stages := ClassifyStages(rep.MITRETechniques, indicators)
	cutoff := now.Add(-k.window)

	existing := k.nodes[tenantID]
	pruned := existing[:0]
	for _, n := range existing {
		if n.observedTS.After(cutoff) {
			pruned = append(pruned, n)
		}
	}

	for _, st := range stages {
		pruned = append(pruned, AttackGraphNode{
			AgentID:    rep.AgentID,
			Hostname:   rep.Hostname,
			Stage:      st,
			StageOrder: tacticOrderMap[st],
			Techniques: append([]string(nil), rep.MITRETechniques...),
			Indicators: append([]string(nil), indicators...),
			ObservedAt: now.UTC().Format(time.RFC3339),
			observedTS: now,
		})
	}
	if len(pruned) > 200 {
		pruned = pruned[len(pruned)-200:]
	}
	k.nodes[tenantID] = pruned
	return k.Snapshot(tenantID, now)
}

// Snapshot builds the current PolymorphicAttackGraph for tenantID.
func (k *KillChainEngine) Snapshot(tenantID int64, now time.Time) PolymorphicAttackGraph {
	cutoff := now.Add(-k.window)
	raw := k.nodes[tenantID]
	nodes := make([]AttackGraphNode, 0, len(raw))
	stageSet := make(map[string]struct{})
	agentSet := make(map[string]struct{})
	var allIndicators []string

	for _, n := range raw {
		if n.observedTS.Before(cutoff) {
			continue
		}
		nodes = append(nodes, n)
		stageSet[n.Stage] = struct{}{}
		agentSet[n.AgentID] = struct{}{}
		allIndicators = append(allIndicators, n.Indicators...)
	}

	stages := make([]string, 0, len(stageSet))
	maxOrder := -1
	for s := range stageSet {
		stages = append(stages, s)
		if tacticOrderMap[s] > maxOrder {
			maxOrder = tacticOrderMap[s]
		}
	}
	sort.Slice(stages, func(i, j int) bool {
		return tacticOrderMap[stages[i]] < tacticOrderMap[stages[j]]
	})

	agents := make([]string, 0, len(agentSet))
	for a := range agentSet {
		agents = append(agents, a)
	}
	sort.Strings(agents)

	// Infer directed temporal edges whenever host A exhibits stage X before host B exhibits stage Y >= X.
	var edges []AttackGraphEdge
	edgeSeen := make(map[string]struct{})
	for i := 0; i < len(nodes); i++ {
		for j := i + 1; j < len(nodes); j++ {
			a, b := nodes[i], nodes[j]
			if a.AgentID == b.AgentID && a.Stage == b.Stage {
				continue
			}
			if b.StageOrder >= a.StageOrder {
				key := a.AgentID + "|" + a.Stage + "->" + b.AgentID + "|" + b.Stage
				if _, dup := edgeSeen[key]; dup {
					continue
				}
				edgeSeen[key] = struct{}{}
				delta := int64(b.observedTS.Sub(a.observedTS).Seconds())
				if delta < 0 {
					delta = 0
				}
				edges = append(edges, AttackGraphEdge{
					FromAgentID: a.AgentID,
					ToAgentID:   b.AgentID,
					FromStage:   a.Stage,
					ToStage:     b.Stage,
					DeltaSec:    delta,
				})
			}
		}
	}

	predicted := ""
	if maxOrder >= 0 && maxOrder+1 < len(killChainStages) {
		predicted = killChainStages[maxOrder+1].Name
	}

	// Polymorphic multi-host swarm detected when >=2 distinct hosts advance across >=2 distinct tactics.
	polymorphicActive := len(agents) >= 2 && len(stages) >= 2

	return PolymorphicAttackGraph{
		TenantID:           tenantID,
		PolymorphicActive:  polymorphicActive,
		StagesObserved:     stages,
		PredictedNextStage: predicted,
		AffectedAgents:     agents,
		Nodes:              nodes,
		Edges:              edges,
		Recommendations:    ExtractPlaybookRecommendations(allIndicators),
		Authorization:      AuthorizationNoGrant,
	}
}

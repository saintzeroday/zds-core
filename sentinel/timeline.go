package sentinel

import (
	"sort"
	"strings"
)

// TimelineEvent is one normalized chronological step in a multi-hop forensic
// attack investigation across one or more hosts (inspired by Timesketch / Sec-Gemini).
type TimelineEvent struct {
	Timestamp string   `json:"timestamp"`
	AgentID   string   `json:"agent_id"`
	Hostname  string   `json:"hostname"`
	Phase     string   `json:"phase"`
	Signals   []string `json:"signals"`
	Entities  []string `json:"entities"`
}

// ForensicTimeline links multi-hop host snapshots into one chronological story
// showing how an attack progressed and which entities (IPs, binaries, accounts)
// connect separate hops.
type ForensicTimeline struct {
	Events         []TimelineEvent `json:"events"`
	SharedEntities []string        `json:"shared_entities,omitempty"`
	PhasesObserved []string        `json:"phases_observed,omitempty"`
	MultiHopChain  bool            `json:"multi_hop_chain"`
}

// BuildForensicTimeline correlates multiple HostSnapshots chronologically and
// identifies shared pivot entities (remote IPs, process names, persistence paths)
// across distinct hosts or attack phases.
func BuildForensicTimeline(snaps []HostSnapshot) ForensicTimeline {
	ordered := append([]HostSnapshot(nil), snaps...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].CollectedAt < ordered[j].CollectedAt
	})

	entityHosts := make(map[string]map[string]struct{})
	phaseSet := make(map[string]struct{})
	var events []TimelineEvent

	for _, snap := range ordered {
		flags := EvaluateDeterministicSignals(snap)
		flags = append(flags, snap.Signals...)
		if len(flags) == 0 {
			continue
		}
		sort.Strings(flags)
		phase := classifyTimelinePhase(flags)
		phaseSet[phase] = struct{}{}

		entSet := make(map[string]struct{})
		for _, p := range snap.Processes {
			if n := strings.TrimSpace(p.Name); n != "" {
				entSet["proc:"+n] = struct{}{}
			}
		}
		for _, c := range snap.Connections {
			if r := strings.TrimSpace(c.RemoteAddr); r != "" {
				entSet["remote:"+r] = struct{}{}
			}
		}
		for _, pe := range snap.Persistence {
			if p := strings.TrimSpace(pe.Path); p != "" {
				entSet["persist:"+p] = struct{}{}
			}
		}
		entities := make([]string, 0, len(entSet))
		hostKey := snap.AgentID
		if hostKey == "" {
			hostKey = snap.Hostname
		}
		for e := range entSet {
			entities = append(entities, e)
			if entityHosts[e] == nil {
				entityHosts[e] = make(map[string]struct{})
			}
			entityHosts[e][hostKey] = struct{}{}
		}
		sort.Strings(entities)
		events = append(events, TimelineEvent{
			Timestamp: snap.CollectedAt,
			AgentID:   snap.AgentID,
			Hostname:  snap.Hostname,
			Phase:     phase,
			Signals:   flags,
			Entities:  entities,
		})
	}

	var shared []string
	for ent, hosts := range entityHosts {
		if len(hosts) >= 2 {
			shared = append(shared, ent)
		}
	}
	sort.Strings(shared)

	phases := make([]string, 0, len(phaseSet))
	for ph := range phaseSet {
		phases = append(phases, ph)
	}
	sort.Strings(phases)

	return ForensicTimeline{
		Events:         events,
		SharedEntities: shared,
		PhasesObserved: phases,
		MultiHopChain:  len(phases) >= 2 || len(shared) > 0,
	}
}

// BuildForensicTimelineFromBulletins correlates tenant swarm threat bulletins
// into a chronological multi-hop forensic timeline across affected hosts.
func BuildForensicTimelineFromBulletins(bulletins []SwarmThreatBulletin) ForensicTimeline {
	snaps := make([]HostSnapshot, 0, len(bulletins))
	for _, b := range bulletins {
		snap := HostSnapshot{
			AgentID:     b.OriginAgentID,
			Hostname:    b.OriginHostname,
			CollectedAt: b.IssuedAt,
			Signals:     append([]string(nil), b.Indicators...),
		}
		for _, ind := range b.Indicators {
			low := strings.ToLower(ind)
			if strings.HasPrefix(low, "remote:") || strings.Contains(low, "outbound:") {
				parts := strings.Split(ind, ":")
				if len(parts) >= 2 {
					snap.Connections = append(snap.Connections, NetConnBrief{RemoteAddr: parts[len(parts)-1], State: "ESTABLISHED"})
				}
			}
		}
		snaps = append(snaps, snap)
	}
	return BuildForensicTimeline(snaps)
}

func classifyTimelinePhase(flags []string) string {
	joined := strings.ToLower(strings.Join(flags, " "))
	switch {
	case strings.Contains(joined, "shadow_copy") || strings.Contains(joined, "shutdown") || strings.Contains(joined, "cryptominer"):
		return "impact"
	case strings.Contains(joined, "archive_encrypt") || strings.Contains(joined, "exfil"):
		return "exfiltration"
	case strings.Contains(joined, "lateral_movement"):
		return "lateral_movement"
	case strings.Contains(joined, "credential") || strings.Contains(joined, "canary_tripwire"):
		return "credential_access"
	case strings.Contains(joined, "persist") || strings.Contains(joined, "registry") || strings.Contains(joined, "schtask") || strings.Contains(joined, "dylib"):
		return "persistence"
	case strings.Contains(joined, "log_or_history") || strings.Contains(joined, "firewall_tamper") || strings.Contains(joined, "prompt_injection"):
		return "defense_evasion"
	case strings.Contains(joined, "recon") || strings.Contains(joined, "honeyport") || strings.Contains(joined, "discovery"):
		return "discovery"
	default:
		return "execution"
	}
}

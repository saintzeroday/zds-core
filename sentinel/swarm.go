package sentinel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	PostureNormal   = "normal"
	PostureElevated = "elevated"
	PostureCampaign = "swarm_campaign_detected"

	defaultBulletinCooldown = 5 * time.Second
	maxBulletinsPerTenant   = 100
	defaultMinQuorumTrust   = 1.5
	minAgentTrustScore      = 0.1
)

// SwarmThreatBulletin is a cryptographically signed, monotonically fenced,
// tenant-scoped threat alert broadcast across connected zds-agent Sentinels.
type SwarmThreatBulletin struct {
	BulletinID           string             `json:"bulletin_id"`
	Epoch                int64              `json:"epoch"`
	TenantID             int64              `json:"tenant_id"`
	OriginAgentID        string             `json:"origin_agent_id"`
	OriginHostname       string             `json:"origin_hostname"`
	Severity             string             `json:"severity"`
	Verdict              string             `json:"verdict"`
	Indicators           []string           `json:"indicators"`
	MITRETechniques      []string           `json:"mitre_techniques,omitempty"`
	Summary              string             `json:"summary"`
	EvidenceSHA256       string             `json:"evidence_sha256"`
	IssuedAt             string             `json:"issued_at"`
	DeployReactiveDecoy  bool               `json:"deploy_reactive_decoy,omitempty"`
	ReactiveDecoyService string             `json:"reactive_decoy_service,omitempty"`
	OriginCert           *AgentIdentityCert `json:"origin_cert,omitempty"`
	SignatureHex         string             `json:"signature_hex,omitempty"`
}

// CorrelatedCampaign represents a multi-host attacker swarm campaign corroborated
// by two or more independent Sentinel agents meeting Byzantine quorum trust.
type CorrelatedCampaign struct {
	CampaignID           string   `json:"campaign_id"`
	TenantID             int64    `json:"tenant_id"`
	Indicator            string   `json:"indicator"`
	AffectedAgents       []string `json:"affected_agents"`
	QuorumTrust          float64  `json:"quorum_trust"`
	Severity             string   `json:"severity"`
	Status               string   `json:"status"`
	Authorization        string   `json:"authorization"` // always "no_grant"
	ProposedFleetActions []string `json:"proposed_fleet_actions"`
	FirstSeenAt          string   `json:"first_seen_at"`
	LastSeenAt           string   `json:"last_seen_at"`
}

// AgentSwarmState tracks the latest verified Sentinel posture and Byzantine trust of one agent.
type AgentSwarmState struct {
	AgentID     string  `json:"agent_id"`
	Hostname    string  `json:"hostname"`
	LastTier    string  `json:"last_tier"`
	LastVerdict string  `json:"last_verdict"`
	Severity    string  `json:"severity"`
	TrustScore  float64 `json:"trust_score"`
	UpdatedAt   string  `json:"updated_at"`
}

// SwarmStatus is the operator-facing snapshot of a tenant's defensive Sentinel swarm.
type SwarmStatus struct {
	TenantID        int64                  `json:"tenant_id"`
	Posture         string                 `json:"posture"`
	Epoch           int64                  `json:"epoch"`
	ActiveAgents    []AgentSwarmState      `json:"active_agents"`
	ActiveBulletins []SwarmThreatBulletin  `json:"active_bulletins"`
	ActiveCampaigns []CorrelatedCampaign   `json:"active_campaigns"`
	AttackGraph     PolymorphicAttackGraph `json:"attack_graph"`
	BroadcastsSent  int64                  `json:"broadcasts_sent"`
	StormsBlocked   int64                  `json:"storms_blocked"`
	Authorization   string                 `json:"authorization"`
}

// IngestDecision describes what the defensive swarm did upon receiving one agent report.
type IngestDecision struct {
	Accepted            bool                    `json:"accepted"`
	Bulletin            *SwarmThreatBulletin    `json:"bulletin,omitempty"`
	CampaignTriggered   *CorrelatedCampaign     `json:"campaign_triggered,omitempty"`
	AttackGraph         *PolymorphicAttackGraph `json:"attack_graph,omitempty"`
	MemoryMatches       []MemoryMatch           `json:"memory_matches,omitempty"`
	ApprovedMemoryBoost bool                    `json:"approved_memory_boost,omitempty"`
	KnownFalsePositive  bool                    `json:"known_false_positive,omitempty"`
	RateLimited         bool                    `json:"rate_limited,omitempty"`
	QuorumInsufficient  bool                    `json:"quorum_insufficient,omitempty"`
	Posture             string                  `json:"posture"`
}

type tenantSwarm struct {
	epoch          int64
	agents         map[string]AgentSwarmState
	trustScores    map[string]float64
	bulletins      []SwarmThreatBulletin
	indicatorHosts map[string]map[string]struct{} // indicator -> set of agentIDs
	campaigns      map[string]*CorrelatedCampaign
	lastBulletinAt map[string]time.Time // per-agent storm limiter
	broadcastsSent int64
	stormsBlocked  int64
}

// SwarmCoordinator coordinates signed peer-alert broadcasts, Byzantine reputation
// weighting, and cross-host lateral-movement correlation across zds-agents.
type SwarmCoordinator struct {
	mu             sync.Mutex
	tenants        map[int64]*tenantSwarm
	cooldown       time.Duration
	minQuorumTrust float64
	signer         *BulletinSigner
	killChain      *KillChainEngine
	memory         *ThreatMemory
	nowFn          func() time.Time
}

// NewSwarmCoordinator constructs a zero-global defensive swarm coordinator.
func NewSwarmCoordinator(cooldown time.Duration) *SwarmCoordinator {
	if cooldown < 0 {
		cooldown = defaultBulletinCooldown
	}
	return &SwarmCoordinator{
		tenants:        make(map[int64]*tenantSwarm),
		cooldown:       cooldown,
		minQuorumTrust: defaultMinQuorumTrust,
		signer:         NewBulletinSigner(nil),
		killChain:      NewKillChainEngine(30 * time.Minute),
		memory:         NewThreatMemory(os.Getenv("ZDS_LOOM_EMBED_URL")),
		nowFn:          func() time.Time { return time.Now().UTC() },
	}
}

// Memory returns the coordinator's local semantic threat memory engine.
func (c *SwarmCoordinator) Memory() *ThreatMemory {
	return c.memory
}

// RecordCampaignDisposition updates both Byzantine agent trust weights and local semantic
// threat memory so future waves inherit operator approvals and suppress known false positives.
func (c *SwarmCoordinator) RecordCampaignDisposition(
	tenantID int64,
	campaign CorrelatedCampaign,
	approved bool,
	operator string,
	playbook string,
) {
	c.RecordAgentFeedback(tenantID, campaign.AffectedAgents, approved)
	if c.memory == nil {
		return
	}
	disp := DispositionDismissed
	if approved {
		disp = DispositionApproved
	}
	text := strings.TrimSpace(campaign.Indicator + " " + playbook)
	c.memory.Remember(context.Background(), ThreatPrecedent{
		PrecedentID: "mem-" + campaign.CampaignID,
		TenantID:    tenantID,
		CampaignID:  campaign.CampaignID,
		Disposition: disp,
		Text:        text,
		Indicators:  []string{campaign.Indicator},
		Playbook:    playbook,
		RecordedBy:  operator,
	})
}

// SetSigningSecret configures the HMAC-SHA256 secret used to sign emitted bulletins.
func (c *SwarmCoordinator) SetSigningSecret(secret []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.signer = NewBulletinSigner(secret)
}

// Signer returns the coordinator's active BulletinSigner for verification tests.
func (c *SwarmCoordinator) Signer() *BulletinSigner {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.signer
}

func (c *SwarmCoordinator) tenantLocked(tenantID int64) *tenantSwarm {
	ts, ok := c.tenants[tenantID]
	if !ok {
		ts = &tenantSwarm{
			agents:         make(map[string]AgentSwarmState),
			trustScores:    make(map[string]float64),
			indicatorHosts: make(map[string]map[string]struct{}),
			campaigns:      make(map[string]*CorrelatedCampaign),
			lastBulletinAt: make(map[string]time.Time),
		}
		c.tenants[tenantID] = ts
	}
	return ts
}

func trustLocked(ts *tenantSwarm, agentID string) float64 {
	v, ok := ts.trustScores[agentID]
	if !ok {
		ts.trustScores[agentID] = 1.0
		return 1.0
	}
	return v
}

// RecordAgentFeedback adjusts Byzantine trust weights after operator campaign review.
// Confirmed threats strengthen corroborating agents' trust; dismissed false positives
// decay their voting weight so compromised/noisy agents cannot poison the swarm.
func (c *SwarmCoordinator) RecordAgentFeedback(tenantID int64, agentIDs []string, confirmed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ts := c.tenantLocked(tenantID)
	for _, aid := range agentIDs {
		cur := trustLocked(ts, aid)
		if confirmed {
			cur = math.Min(1.0, math.Round((cur+0.1)*100)/100)
		} else {
			cur = math.Max(minAgentTrustScore, math.Round((cur*0.5)*100)/100)
		}
		ts.trustScores[aid] = cur
		if st, ok := ts.agents[aid]; ok {
			st.TrustScore = cur
			ts.agents[aid] = st
		}
	}
}

// IngestReport validates a Sentinel TriageReport from one zds-agent, updates fleet state,
// applies Byzantine trust weighting, correlates cross-host indicators, and emits a
// cryptographically signed SwarmThreatBulletin for sibling agents.
func (c *SwarmCoordinator) IngestReport(tenantID int64, report TriageReport) (IngestDecision, error) {
	if err := ValidateReport(report); err != nil {
		return IngestDecision{}, err
	}
	if strings.TrimSpace(report.AgentID) == "" {
		return IngestDecision{}, fmt.Errorf("agent_id is required for swarm ingestion")
	}

	// Recall semantic precedents outside the coordinator lock so loopback embeddings never block swarm traffic.
	var memMatches []MemoryMatch
	var approvedBoost, knownFP bool
	if c.memory != nil && (report.Verdict != "benign" || len(report.DeterministicFlags) > 0) {
		queryText := strings.TrimSpace(strings.Join(report.DeterministicFlags, " ") + " " + strings.Join(report.MITRETechniques, " ") + " " + report.Summary)
		memMatches = c.memory.Recall(context.Background(), tenantID, queryText, 3)
		approvedBoost, knownFP = ClassifyPrecedent(memMatches)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.nowFn()
	nowISO := now.Format(time.RFC3339)
	ts := c.tenantLocked(tenantID)
	agentTrust := trustLocked(ts, report.AgentID)
	ts.agents[report.AgentID] = AgentSwarmState{
		AgentID:     report.AgentID,
		Hostname:    report.Hostname,
		LastTier:    report.FinalTier,
		LastVerdict: report.Verdict,
		Severity:    report.Severity,
		TrustScore:  agentTrust,
		UpdatedAt:   nowISO,
	}

	// Benign low-severity reports with zero deterministic/drift flags update fleet health only.
	if report.Verdict == "benign" && len(report.DeterministicFlags) == 0 {
		return IngestDecision{
			Accepted: true,
			Posture:  postureLocked(ts),
		}, nil
	}

	// Anti-storm barrier: decay trust and block sibling flooding if agent violates cooldown.
	if c.cooldown > 0 {
		if prev, ok := ts.lastBulletinAt[report.AgentID]; ok && now.Sub(prev) < c.cooldown {
			ts.stormsBlocked++
			decayed := math.Max(minAgentTrustScore, math.Round((agentTrust*0.5)*100)/100)
			ts.trustScores[report.AgentID] = decayed
			st := ts.agents[report.AgentID]
			st.TrustScore = decayed
			ts.agents[report.AgentID] = st
			return IngestDecision{
				Accepted:    true,
				RateLimited: true,
				Posture:     postureLocked(ts),
			}, nil
		}
	}

	indicators := extractReportIndicators(report)
	if len(indicators) == 0 {
		indicators = []string{fmt.Sprintf("verdict:%s:%s", report.Verdict, report.Severity)}
	}

	ts.epoch++
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d:%d:%s:%s", tenantID, ts.epoch, report.AgentID, report.EvidenceSHA256)))
	deployDecoy, decoySvc := shouldTriggerReactiveDecoy(indicators, report.MITRETechniques)
	bulletin := SwarmThreatBulletin{
		BulletinID:           "blt-" + hex.EncodeToString(sum[:8]),
		Epoch:                ts.epoch,
		TenantID:             tenantID,
		OriginAgentID:        report.AgentID,
		OriginHostname:       report.Hostname,
		Severity:             report.Severity,
		Verdict:              report.Verdict,
		Indicators:           indicators,
		MITRETechniques:      report.MITRETechniques,
		Summary:              RedactSecrets(report.Summary),
		EvidenceSHA256:       report.EvidenceSHA256,
		IssuedAt:             nowISO,
		DeployReactiveDecoy:  deployDecoy,
		ReactiveDecoyService: decoySvc,
	}
	if c.signer != nil {
		c.signer.Sign(&bulletin)
	}
	ts.lastBulletinAt[report.AgentID] = now
	ts.bulletins = append(ts.bulletins, bulletin)
	if len(ts.bulletins) > maxBulletinsPerTenant {
		ts.bulletins = ts.bulletins[len(ts.bulletins)-maxBulletinsPerTenant:]
	}

	// Byzantine-weighted multi-host lateral movement / attacker-swarm correlation.
	var triggered *CorrelatedCampaign
	quorumShort := false
	for _, ind := range indicators {
		hosts, ok := ts.indicatorHosts[ind]
		if !ok {
			hosts = make(map[string]struct{})
			ts.indicatorHosts[ind] = hosts
		}
		hosts[report.AgentID] = struct{}{}

		if len(hosts) >= 2 {
			affected := make([]string, 0, len(hosts))
			var quorumTrust float64
			for aid := range hosts {
				affected = append(affected, aid)
				quorumTrust += trustLocked(ts, aid)
			}
			quorumTrust = math.Round(quorumTrust*100) / 100
			sort.Strings(affected)

			if quorumTrust < c.minQuorumTrust {
				quorumShort = true
				continue
			}

			camp, exists := ts.campaigns[ind]
			if !exists {
				csum := sha256.Sum256([]byte(fmt.Sprintf("camp:%d:%s", tenantID, ind)))
				camp = &CorrelatedCampaign{
					CampaignID:     "cmp-" + hex.EncodeToString(csum[:8]),
					TenantID:       tenantID,
					Indicator:      ind,
					AffectedAgents: affected,
					QuorumTrust:    quorumTrust,
					Severity:       elevateSeverity(report.Severity),
					Status:         "active_swarm_attack",
					Authorization:  AuthorizationNoGrant,
					ProposedFleetActions: []string{
						fmt.Sprintf("Operator approve fleet-wide block/containment for correlated indicator %q across %d hosts (quorum_trust=%.2f)", ind, len(affected), quorumTrust),
						"Verify affected hosts via ZDS Core EDRShield and isolate compromised endpoints on operator approval",
					},
					FirstSeenAt: nowISO,
					LastSeenAt:  nowISO,
				}
				ts.campaigns[ind] = camp
			} else {
				camp.AffectedAgents = affected
				camp.QuorumTrust = quorumTrust
				camp.Severity = elevateSeverity(report.Severity)
				camp.LastSeenAt = nowISO
			}
			cp := *camp
			triggered = &cp
		}
	}

	// Polymorphic multi-host kill-chain graph correlation (catches mutating Red AI swarms
	// advancing across ATT&CK stages even when zero raw IOC strings repeat across hosts).
	graph := c.killChain.Observe(tenantID, report, indicators, now)
	if triggered == nil && graph.PolymorphicActive {
		var polyTrust float64
		for _, aid := range graph.AffectedAgents {
			polyTrust += trustLocked(ts, aid)
		}
		polyTrust = math.Round(polyTrust*100) / 100
		if polyTrust >= c.minQuorumTrust {
			polyKey := "polymorphic_killchain:" + strings.Join(graph.StagesObserved, "->")
			camp, exists := ts.campaigns[polyKey]
			if !exists {
				csum := sha256.Sum256([]byte(fmt.Sprintf("poly:%d:%s", tenantID, polyKey)))
				actions := []string{
					fmt.Sprintf("Polymorphic multi-host kill-chain detected (%s) across %d hosts (quorum_trust=%.2f)",
						strings.Join(graph.StagesObserved, " -> "), len(graph.AffectedAgents), polyTrust),
				}
				if graph.PredictedNextStage != "" {
					actions = append(actions, "Predicted next Red swarm tactic: "+graph.PredictedNextStage)
				}
				for _, rec := range graph.Recommendations {
					actions = append(actions, fmt.Sprintf("Suggested operator containment (%s): %s [%s]", rec.Action, rec.Target, rec.Reason))
				}
				camp = &CorrelatedCampaign{
					CampaignID:           "cmp-" + hex.EncodeToString(csum[:8]),
					TenantID:             tenantID,
					Indicator:            polyKey,
					AffectedAgents:       graph.AffectedAgents,
					QuorumTrust:          polyTrust,
					Severity:             elevateSeverity(report.Severity),
					Status:               "active_swarm_attack",
					Authorization:        AuthorizationNoGrant,
					ProposedFleetActions: actions,
					FirstSeenAt:          nowISO,
					LastSeenAt:           nowISO,
				}
				ts.campaigns[polyKey] = camp
			} else {
				camp.AffectedAgents = graph.AffectedAgents
				camp.QuorumTrust = polyTrust
				camp.Severity = elevateSeverity(report.Severity)
				camp.LastSeenAt = nowISO
			}
			cp := *camp
			triggered = &cp
		} else {
			quorumShort = true
		}
	}

	graphCopy := graph
	return IngestDecision{
		Accepted:            true,
		Bulletin:            &bulletin,
		CampaignTriggered:   triggered,
		AttackGraph:         &graphCopy,
		MemoryMatches:       memMatches,
		ApprovedMemoryBoost: approvedBoost,
		KnownFalsePositive:  knownFP,
		QuorumInsufficient:  quorumShort && triggered == nil,
		Posture:             postureLocked(ts),
	}, nil
}

// RecordBroadcasts increments the delivered fleet broadcast counter for tenantID.
func (c *SwarmCoordinator) RecordBroadcasts(tenantID int64, delivered int) {
	if delivered <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ts := c.tenantLocked(tenantID)
	ts.broadcastsSent += int64(delivered)
}

// Status returns a tenant-isolated snapshot of the defensive Sentinel swarm.
func (c *SwarmCoordinator) Status(tenantID int64) SwarmStatus {
	c.mu.Lock()
	defer c.mu.Unlock()

	ts := c.tenantLocked(tenantID)
	agents := make([]AgentSwarmState, 0, len(ts.agents))
	for _, a := range ts.agents {
		agents = append(agents, a)
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].AgentID < agents[j].AgentID })

	campaigns := make([]CorrelatedCampaign, 0, len(ts.campaigns))
	for _, cp := range ts.campaigns {
		campaigns = append(campaigns, *cp)
	}
	sort.Slice(campaigns, func(i, j int) bool { return campaigns[i].CampaignID < campaigns[j].CampaignID })

	bulletins := make([]SwarmThreatBulletin, len(ts.bulletins))
	copy(bulletins, ts.bulletins)

	return SwarmStatus{
		TenantID:        tenantID,
		Posture:         postureLocked(ts),
		Epoch:           ts.epoch,
		ActiveAgents:    agents,
		ActiveBulletins: bulletins,
		ActiveCampaigns: campaigns,
		AttackGraph:     c.killChain.Snapshot(tenantID, c.nowFn()),
		BroadcastsSent:  ts.broadcastsSent,
		StormsBlocked:   ts.stormsBlocked,
		Authorization:   AuthorizationNoGrant,
	}
}

func postureLocked(ts *tenantSwarm) string {
	if len(ts.campaigns) > 0 {
		return PostureCampaign
	}
	if len(ts.bulletins) > 0 {
		return PostureElevated
	}
	return PostureNormal
}

func elevateSeverity(sev string) string {
	if sev == "high" || sev == "critical" {
		return "critical"
	}
	return "high"
}

func shouldTriggerReactiveDecoy(indicators, techniques []string) (bool, string) {
	for _, t := range techniques {
		up := strings.ToUpper(strings.TrimSpace(t))
		if strings.HasPrefix(up, "T1046") || strings.HasPrefix(up, "T1082") || strings.HasPrefix(up, "T1021") || strings.HasPrefix(up, "T1552") {
			return true, "internal-redis"
		}
	}
	for _, ind := range indicators {
		low := strings.ToLower(ind)
		if strings.Contains(low, "deception_honeyport") || strings.Contains(low, "discovery_burst") ||
			strings.Contains(low, "canary_tripwire") || strings.Contains(low, "host_recon_cmd") {
			return true, "internal-redis"
		}
	}
	return false, ""
}

func extractReportIndicators(r TriageReport) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		v := strings.TrimSpace(RedactSecrets(s))
		if v == "" {
			return
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	for _, f := range r.DeterministicFlags {
		add(f)
	}
	for _, m := range r.MITRETechniques {
		add("mitre:" + m)
	}
	sort.Strings(out)
	return out
}

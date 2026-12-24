package sentinel

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Decentralized Blocklist Protocol (DBP) accusation reasons (BU-DEPEND-Lab/DBP in v247).
const (
	AccuseForgedEvidence = "forged_evidence"
	AccuseStormFlood     = "storm_flood"
	AccuseContradiction  = "contradiction"
	AccuseSybilAttempt   = "sybil_attempt"
)

// PeerAccusation is an Ed25519-signed accusation issued by one authenticated Sentinel
// against a peer observed behaving in a Byzantine manner (flooding, spoofing, or
// emitting unverifiable contradictions).
type PeerAccusation struct {
	AccusationID   string            `json:"accusation_id"`
	TenantID       int64             `json:"tenant_id"`
	AccuserAgentID string            `json:"accuser_agent_id"`
	AccusedAgentID string            `json:"accused_agent_id"`
	Reason         string            `json:"reason"`
	EvidenceHash   string            `json:"evidence_hash"`
	IssuedAt       int64             `json:"issued_at"`
	AccuserCert    AgentIdentityCert `json:"accuser_cert"`
	SignatureHex   string            `json:"signature_hex"`
}

// SignAccusation signs a PeerAccusation with the accusing agent's unique Ed25519 key.
func (s *AgentSigner) SignAccusation(acc *PeerAccusation) error {
	if s == nil || acc == nil {
		return fmt.Errorf("nil signer or accusation")
	}
	if acc.AccusedAgentID == "" || acc.AccusedAgentID == s.cert.AgentID {
		return fmt.Errorf("invalid accused agent id %q", acc.AccusedAgentID)
	}
	acc.TenantID = s.cert.TenantID
	acc.AccuserAgentID = s.cert.AgentID
	acc.AccuserCert = s.cert
	if acc.IssuedAt == 0 {
		acc.IssuedAt = time.Now().UTC().Unix()
	}
	sig := ed25519.Sign(s.priv, []byte(canonicalAccusationInput(*acc)))
	acc.SignatureHex = hex.EncodeToString(sig)
	return nil
}

func canonicalAccusationInput(a PeerAccusation) string {
	return fmt.Sprintf("zds-sentinel-dbp-v1|%s|%d|%s|%s|%s|%s|%d",
		a.AccusationID, a.TenantID, a.AccuserAgentID, a.AccusedAgentID, a.Reason, a.EvidenceHash, a.IssuedAt)
}

// DecentralizedBlocklist tracks verified inter-agent accusations and automatically
// quarantines Byzantine peers once >= threshold distinct non-blocklisted peers accuse
// them (preventing Byzantine nodes from weaponizing accusations against honest peers).
type DecentralizedBlocklist struct {
	mu          sync.RWMutex
	caPub       ed25519.PublicKey
	threshold   int                                  // f+1 distinct authenticated accusers required (default 2)
	accusations map[string]map[string]PeerAccusation // accusedID -> accuserID -> accusation
	blocked     map[string]time.Time                 // accusedID -> blockedAt
	nowFn       func() time.Time
}

// NewDecentralizedBlocklist constructs a DBP tracker verified against caPub.
func NewDecentralizedBlocklist(caPub ed25519.PublicKey, threshold int) *DecentralizedBlocklist {
	if threshold < 2 {
		threshold = 2
	}
	return &DecentralizedBlocklist{
		caPub:       caPub,
		threshold:   threshold,
		accusations: make(map[string]map[string]PeerAccusation),
		blocked:     make(map[string]time.Time),
		nowFn:       func() time.Time { return time.Now().UTC() },
	}
}

// RecordAccusation verifies CA cert + Ed25519 signature, rejects self-accusations and
// accusations originating from already-blocklisted Byzantine peers, and returns
// (newlyBlocklisted, err).
func (d *DecentralizedBlocklist) RecordAccusation(acc PeerAccusation) (bool, error) {
	now := d.nowFn()
	pub, err := VerifyAgentCert(d.caPub, acc.AccuserCert, now.Unix())
	if err != nil {
		return false, fmt.Errorf("invalid accuser cert: %w", err)
	}
	if acc.AccuserCert.AgentID != acc.AccuserAgentID || acc.AccuserCert.TenantID != acc.TenantID {
		return false, fmt.Errorf("accuser identity mismatch")
	}
	if acc.AccusedAgentID == "" || acc.AccusedAgentID == acc.AccuserAgentID {
		return false, fmt.Errorf("invalid accusation target")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(acc.SignatureHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false, fmt.Errorf("malformed accusation signature")
	}
	if !ed25519.Verify(pub, []byte(canonicalAccusationInput(acc)), sig) {
		return false, fmt.Errorf("accusation signature mismatch")
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	// Anti-weaponization: ignore accusations submitted by peers already quarantined as Byzantine.
	if _, accuserBad := d.blocked[acc.AccuserAgentID]; accuserBad {
		return false, fmt.Errorf("accuser %q is blocklisted", acc.AccuserAgentID)
	}

	if d.accusations[acc.AccusedAgentID] == nil {
		d.accusations[acc.AccusedAgentID] = make(map[string]PeerAccusation)
	}
	d.accusations[acc.AccusedAgentID][acc.AccuserAgentID] = acc

	if _, already := d.blocked[acc.AccusedAgentID]; already {
		return false, nil
	}

	// Count only active accusations from currently non-blocklisted accusers.
	validCount := 0
	for accuserID := range d.accusations[acc.AccusedAgentID] {
		if _, bad := d.blocked[accuserID]; !bad {
			validCount++
		}
	}
	if validCount >= d.threshold {
		d.blocked[acc.AccusedAgentID] = now
		return true, nil
	}
	return false, nil
}

// IsBlocked reports whether agentID has been quarantined by decentralized peer consensus.
func (d *DecentralizedBlocklist) IsBlocked(agentID string) bool {
	if d == nil {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	_, ok := d.blocked[agentID]
	return ok
}

// BlockedAgents returns a sorted snapshot of all blocklisted agent IDs.
func (d *DecentralizedBlocklist) BlockedAgents() []string {
	if d == nil {
		return nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]string, 0, len(d.blocked))
	for id := range d.blocked {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// DelayCheckProposal implements an rmader-style bounded delay-check window (mit-acl/rmader
// in v247): before committing a fleet-wide escalation, proposals wait DeltaComm while
// remaining open to contradicting peer telemetry or DBP blocklist invalidation.
type DelayCheckProposal struct {
	ProposalID   string
	Indicator    string
	Voters       []string
	CreatedAt    time.Time
	CommitAfter  time.Time
	Contradicted bool
	AbortReason  string
}

// DelayCheckGate enforces bounded communication-delay safety checks before committing
// decentralized swarm decisions.
type DelayCheckGate struct {
	mu        sync.Mutex
	deltaComm time.Duration
	blocklist *DecentralizedBlocklist
	proposals map[string]*DelayCheckProposal
	nowFn     func() time.Time
}

// NewDelayCheckGate constructs an rmader-style delay-check gate with window deltaComm.
func NewDelayCheckGate(deltaComm time.Duration, blocklist *DecentralizedBlocklist) *DelayCheckGate {
	if deltaComm <= 0 {
		deltaComm = 2 * time.Second
	}
	return &DelayCheckGate{
		deltaComm: deltaComm,
		blocklist: blocklist,
		proposals: make(map[string]*DelayCheckProposal),
		nowFn:     func() time.Time { return time.Now().UTC() },
	}
}

// Propose opens a bounded delay-check window for a decentralized decision.
func (g *DelayCheckGate) Propose(proposalID, indicator string, voters []string) DelayCheckProposal {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFn()
	p := &DelayCheckProposal{
		ProposalID:  proposalID,
		Indicator:   indicator,
		Voters:      append([]string(nil), voters...),
		CreatedAt:   now,
		CommitAfter: now.Add(g.deltaComm),
	}
	g.proposals[proposalID] = p
	return *p
}

// RecordContradiction aborts a pending proposal if an honest peer presents contradicting
// evidence during the rmader delay-check window.
func (g *DelayCheckGate) RecordContradiction(proposalID, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if p, ok := g.proposals[proposalID]; ok {
		p.Contradicted = true
		p.AbortReason = reason
	}
}

// CanCommit evaluates whether the delay-check window has elapsed with zero contradictions
// AND enough non-blocklisted voters remaining (>= minCleanVoters).
func (g *DelayCheckGate) CanCommit(proposalID string, minCleanVoters int) (ready bool, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p, ok := g.proposals[proposalID]
	if !ok {
		return false, "proposal_not_found"
	}
	if p.Contradicted {
		return false, "contradicted:" + p.AbortReason
	}
	if g.nowFn().Before(p.CommitAfter) {
		return false, "delay_check_window_active"
	}
	clean := 0
	for _, v := range p.Voters {
		if g.blocklist == nil || !g.blocklist.IsBlocked(v) {
			clean++
		}
	}
	if clean < minCleanVoters {
		return false, fmt.Sprintf("voters_quarantined_by_dbp:%d_lt_%d", clean, minCleanVoters)
	}
	return true, "delay_check_passed"
}

package sentinel

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"time"
)

const (
	defaultGossipTTL      = 3
	maxGossipPacketBytes  = 32 << 10
	defaultGossipCacheCap = 512
)

// GossipPacket is a cryptographically signed peer-to-peer threat bulletin exchanged
// directly between zds-agent Sentinels over UDP so the defensive swarm stays
// coordinated even if the central zds-core server is partitioned or DDoSed.
type GossipPacket struct {
	SenderAgentID string              `json:"sender_agent_id"`
	TTL           int                 `json:"ttl"`
	Bulletin      SwarmThreatBulletin `json:"bulletin"`
}

// GossipHandler is invoked whenever a peer receives a fresh, signature-verified
// bulletin from a neighboring Sentinel agent.
type GossipHandler func(pkt GossipPacket)

// GossipNode implements a partition-tolerant, cryptographically authenticated
// peer-to-peer UDP gossip mesh inside zds-agent (rmader + SLIDE_SLAM + CollMot).
type GossipNode struct {
	agentID     string
	tenantID    int64
	signer      *BulletinSigner
	caPub       ed25519.PublicKey
	agentSigner *AgentSigner
	blocklist   *DecentralizedBlocklist
	conn        *net.UDPConn
	peers       []string
	onRecv      GossipHandler

	mu             sync.Mutex
	seenBulletins  map[string]struct{}
	originMaxEpoch map[string]int64
	localQuorum    map[string]map[string]struct{} // indicator -> set of corroborating agentIDs
	receivedCount  int64
	forwardedCount int64
	rejectedCount  int64
	closed         bool
}

// NewGossipNode binds a UDP socket on listenAddr (e.g. "127.0.0.1:0" or "0.0.0.0:9443")
// and verifies every incoming peer bulletin against sharedSecret and tenantID.
func NewGossipNode(
	agentID string,
	tenantID int64,
	listenAddr string,
	peers []string,
	sharedSecret []byte,
	onRecv GossipHandler,
) (*GossipNode, error) {
	if agentID == "" {
		return nil, fmt.Errorf("gossip node requires agent_id")
	}
	if len(sharedSecret) == 0 {
		return nil, fmt.Errorf("gossip node requires non-empty shared secret")
	}
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve gossip listen addr: %w", err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen gossip udp: %w", err)
	}
	cleanPeers := make([]string, len(peers))
	copy(cleanPeers, peers)
	return &GossipNode{
		agentID:        agentID,
		tenantID:       tenantID,
		signer:         NewBulletinSigner(sharedSecret),
		conn:           conn,
		peers:          cleanPeers,
		onRecv:         onRecv,
		seenBulletins:  make(map[string]struct{}),
		originMaxEpoch: make(map[string]int64),
		localQuorum:    make(map[string]map[string]struct{}),
	}, nil
}

// Addr returns the bound UDP address (useful when bound to port 0).
func (g *GossipNode) Addr() string {
	return g.conn.LocalAddr().String()
}

// SetPeers updates the peer address list (thread-safe).
func (g *GossipNode) SetPeers(peers []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.peers = append([]string(nil), peers...)
}

// EnableAsymmetricPKI switches P2P gossip authentication from shared symmetric HMAC
// to per-agent CA-signed Ed25519 certificates + Decentralized Blocklist Protocol (DBP)
// quarantine filtering, eliminating Sybil spoofing from compromised hosts.
func (g *GossipNode) EnableAsymmetricPKI(caPub ed25519.PublicKey, signer *AgentSigner, blocklist *DecentralizedBlocklist) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.caPub = caPub
	g.agentSigner = signer
	g.blocklist = blocklist
}

// Start runs the non-blocking UDP receive loop until ctx is cancelled or Close is called.
func (g *GossipNode) Start(ctx context.Context) {
	go func() {
		<-ctx.Done()
		_ = g.Close()
	}()
	go g.readLoop()
}

// Close shuts down the gossip UDP socket cleanly.
func (g *GossipNode) Close() error {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	g.mu.Unlock()
	return g.conn.Close()
}

// Publish signs bulletin if needed, records local corroboration, and broadcasts
// it directly to all known peer Sentinels over UDP.
func (g *GossipNode) Publish(bulletin SwarmThreatBulletin) (int, error) {
	if bulletin.TenantID == 0 {
		bulletin.TenantID = g.tenantID
	}
	if bulletin.OriginAgentID == "" {
		bulletin.OriginAgentID = g.agentID
	}
	g.mu.Lock()
	as := g.agentSigner
	g.mu.Unlock()
	if as != nil {
		if err := as.SignBulletin(&bulletin); err != nil {
			return 0, err
		}
	} else if bulletin.SignatureHex == "" {
		g.signer.Sign(&bulletin)
	}

	g.mu.Lock()
	g.seenBulletins[bulletin.BulletinID] = struct{}{}
	if bulletin.Epoch > g.originMaxEpoch[bulletin.OriginAgentID] {
		g.originMaxEpoch[bulletin.OriginAgentID] = bulletin.Epoch
	}
	g.recordCorroborationLocked(bulletin)
	peers := append([]string(nil), g.peers...)
	g.mu.Unlock()

	pkt := GossipPacket{
		SenderAgentID: g.agentID,
		TTL:           defaultGossipTTL,
		Bulletin:      bulletin,
	}
	return g.sendToPeers(pkt, peers, "")
}

// CorroboratingPeers returns the sorted count of independent agents (including self)
// that have reported indicator over the decentralized P2P mesh.
func (g *GossipNode) CorroboratingPeers(indicator string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.localQuorum[indicator])
}

// Stats returns live P2P gossip telemetry counters.
func (g *GossipNode) Stats() (received, forwarded, rejected int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.receivedCount, g.forwardedCount, g.rejectedCount
}

func (g *GossipNode) readLoop() {
	buf := make([]byte, maxGossipPacketBytes)
	for {
		_ = g.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, srcAddr, err := g.conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				g.mu.Lock()
				done := g.closed
				g.mu.Unlock()
				if done {
					return
				}
				continue
			}
			return
		}
		g.handleDatagram(buf[:n], srcAddr.String())
	}
}

func (g *GossipNode) handleDatagram(raw []byte, src string) {
	var pkt GossipPacket
	if err := json.Unmarshal(raw, &pkt); err != nil {
		g.incRejected()
		return
	}
	b := pkt.Bulletin
	// 1. Strict tenant isolation: drop packets from other tenants immediately.
	if b.TenantID != g.tenantID {
		g.incRejected()
		return
	}
	// 2. Cryptographic signature verification (Ed25519 CA-bound PKI when enabled, else HMAC-SHA256)
	// + Decentralized Blocklist (DBP) Byzantine quarantine drop at the UDP boundary.
	g.mu.Lock()
	caPub := g.caPub
	bl := g.blocklist
	g.mu.Unlock()
	if bl != nil && bl.IsBlocked(b.OriginAgentID) {
		g.incRejected()
		return
	}
	if len(caPub) == ed25519.PublicKeySize {
		if err := VerifyAsymmetricBulletin(caPub, b, time.Now().UTC().Unix()); err != nil {
			g.incRejected()
			return
		}
	} else {
		if err := g.signer.Verify(b); err != nil {
			g.incRejected()
			return
		}
	}
	// 3. Monotonic per-origin epoch + anti-replay deduplication.
	g.mu.Lock()
	if _, dup := g.seenBulletins[b.BulletinID]; dup {
		g.mu.Unlock()
		return
	}
	if b.Epoch <= g.originMaxEpoch[b.OriginAgentID] {
		g.rejectedCount++
		g.mu.Unlock()
		return
	}
	if len(g.seenBulletins) >= defaultGossipCacheCap {
		g.seenBulletins = make(map[string]struct{})
	}
	g.seenBulletins[b.BulletinID] = struct{}{}
	g.originMaxEpoch[b.OriginAgentID] = b.Epoch
	g.receivedCount++
	g.recordCorroborationLocked(b)
	peers := append([]string(nil), g.peers...)
	handler := g.onRecv
	g.mu.Unlock()

	if handler != nil {
		handler(pkt)
	}

	// 4. Bounded multi-hop gossip forwarding (TTL decrement stops storms).
	if pkt.TTL > 1 && len(peers) > 0 {
		fwd := GossipPacket{
			SenderAgentID: g.agentID,
			TTL:           pkt.TTL - 1,
			Bulletin:      b,
		}
		sent, _ := g.sendToPeers(fwd, peers, src)
		if sent > 0 {
			g.mu.Lock()
			g.forwardedCount += int64(sent)
			g.mu.Unlock()
		}
	}
}

func (g *GossipNode) recordCorroborationLocked(b SwarmThreatBulletin) {
	for _, ind := range b.Indicators {
		set, ok := g.localQuorum[ind]
		if !ok {
			set = make(map[string]struct{})
			g.localQuorum[ind] = set
		}
		set[b.OriginAgentID] = struct{}{}
	}
}

func (g *GossipNode) sendToPeers(pkt GossipPacket, peers []string, skipAddr string) (int, error) {
	raw, err := json.Marshal(pkt)
	if err != nil {
		return 0, fmt.Errorf("marshal gossip packet: %w", err)
	}
	if len(raw) > maxGossipPacketBytes {
		return 0, fmt.Errorf("gossip packet exceeds size limit")
	}
	sent := 0
	selfAddr := g.Addr()
	for _, peer := range peers {
		if peer == "" || peer == selfAddr || peer == skipAddr {
			continue
		}
		dst, rErr := net.ResolveUDPAddr("udp", peer)
		if rErr != nil {
			continue
		}
		if _, wErr := g.conn.WriteToUDP(raw, dst); wErr == nil {
			sent++
		}
	}
	return sent, nil
}

func (g *GossipNode) incRejected() {
	g.mu.Lock()
	g.rejectedCount++
	g.mu.Unlock()
}

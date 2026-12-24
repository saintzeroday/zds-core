package sentinel

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGossipMeshPartitionTolerantPeerConsensus(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	secret := []byte("zds-p2p-gossip-test-secret-32bytes")
	var recv2, recv3, recvTenant2 atomic.Int32

	n1, err := NewGossipNode("peer-1", 1, "127.0.0.1:0", nil, secret, nil)
	if err != nil {
		t.Fatalf("NewGossipNode 1: %v", err)
	}
	n2, err := NewGossipNode("peer-2", 1, "127.0.0.1:0", nil, secret, func(GossipPacket) { recv2.Add(1) })
	if err != nil {
		t.Fatalf("NewGossipNode 2: %v", err)
	}
	n3, err := NewGossipNode("peer-3", 1, "127.0.0.1:0", nil, secret, func(GossipPacket) { recv3.Add(1) })
	if err != nil {
		t.Fatalf("NewGossipNode 3: %v", err)
	}
	nTenant2, err := NewGossipNode("peer-other", 2, "127.0.0.1:0", nil, secret, func(GossipPacket) { recvTenant2.Add(1) })
	if err != nil {
		t.Fatalf("NewGossipNode tenant2: %v", err)
	}

	// Chain topology: peer-1 -> peer-2 -> peer-3 (proves multi-hop gossip with ZERO central server!)
	n1.SetPeers([]string{n2.Addr(), nTenant2.Addr()})
	n2.SetPeers([]string{n3.Addr()})
	n1.Start(ctx)
	n2.Start(ctx)
	n3.Start(ctx)
	nTenant2.Start(ctx)

	b1 := SwarmThreatBulletin{
		BulletinID:     "blt-p2p-001",
		Epoch:          1,
		TenantID:       1,
		OriginAgentID:  "peer-1",
		Severity:       "critical",
		Verdict:        "malicious",
		Indicators:     []string{"exposed_port:4444:common_reverse_shell:nc"},
		EvidenceSHA256: strings.Repeat("a", 64),
		IssuedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	if _, err := n1.Publish(b1); err != nil {
		t.Fatalf("n1.Publish: %v", err)
	}

	// Wait up to 2s for 2-hop P2P propagation: peer-1 -> peer-2 -> peer-3.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if recv2.Load() >= 1 && recv3.Load() >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if recv2.Load() != 1 || recv3.Load() != 1 {
		t.Errorf("multi-hop P2P delivery failed: recv2=%d recv3=%d", recv2.Load(), recv3.Load())
	}
	if recvTenant2.Load() != 0 {
		t.Errorf("cross-tenant P2P leak: tenant2 received %d packets", recvTenant2.Load())
	}

	// Peer 2 corroborates same indicator -> Peer 3 reaches decentralized P2P quorum (>=2 peers)!
	b2 := b1
	b2.BulletinID = "blt-p2p-002"
	b2.OriginAgentID = "peer-2"
	b2.Epoch = 1
	b2.SignatureHex = ""
	if _, err := n2.Publish(b2); err != nil {
		t.Fatalf("n2.Publish: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if n3.CorroboratingPeers("exposed_port:4444:common_reverse_shell:nc") >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := n3.CorroboratingPeers("exposed_port:4444:common_reverse_shell:nc"); got != 2 {
		t.Errorf("n3 decentralized quorum = %d, want 2", got)
	}
}

func TestHostWatcherDetectsRealtimePersistenceDrop(t *testing.T) {
	watchDir := t.TempDir()
	baseSnap := HostSnapshot{
		AgentID:  "watch-host",
		Hostname: "mac-watch",
		Processes: []ProcessBrief{
			{PID: "1", Name: "launchd", User: "root"},
		},
	}
	watcher := NewHostWatcher(
		50*time.Millisecond,
		func(context.Context) (HostSnapshot, error) { return baseSnap, nil },
		NewHostBaseline(1),
		[]string{watchDir},
		nil,
	)

	// Poll 1 primes baseline and persistence directory hashes.
	ev1, err := watcher.PollOnce(context.Background())
	if err != nil || ev1 != nil {
		t.Fatalf("prime PollOnce = (%+v, %v), want (nil, nil)", ev1, err)
	}

	// Simulate an attacker dropping a stealth LaunchAgent plist into watched dir!
	dropPath := filepath.Join(watchDir, "com.stealth.backdoor.plist")
	if err := os.WriteFile(dropPath, []byte("<plist>stealth</plist>"), 0o600); err != nil {
		t.Fatalf("write drop file: %v", err)
	}

	ev2, err := watcher.PollOnce(context.Background())
	if err != nil || ev2 == nil {
		t.Fatalf("expected immediate WatchEvent on persistence drop, got (%+v, %v)", ev2, err)
	}
	if !strings.Contains(strings.Join(ev2.Triggers, ","), "realtime_watch:persistence_created:") {
		t.Errorf("unexpected triggers: %v", ev2.Triggers)
	}
}

func TestGossipMeshNonLoopbackLANInterface(t *testing.T) {
	var lanIP string
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && !ipNet.IP.IsLoopback() {
				if ip4 := ipNet.IP.To4(); ip4 != nil {
					lanIP = ip4.String()
					break
				}
			}
		}
	}
	if lanIP == "" {
		t.Skip("no non-loopback IPv4 LAN interface available in this environment")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	secret := []byte("zds-lan-en0-gossip-secret-32byte!")
	bindAddr := net.JoinHostPort(lanIP, "0")

	var recv2 atomic.Int32
	n2, err := NewGossipNode("lan-peer-2", 1, bindAddr, nil, secret, func(GossipPacket) {
		recv2.Add(1)
	})
	if err != nil {
		t.Fatalf("bind lan peer 2 on %s: %v", bindAddr, err)
	}
	defer n2.Close()
	n2.Start(ctx)

	n1, err := NewGossipNode("lan-peer-1", 1, bindAddr, []string{n2.Addr()}, secret, nil)
	if err != nil {
		t.Fatalf("bind lan peer 1 on %s: %v", bindAddr, err)
	}
	defer n1.Close()
	n1.Start(ctx)

	_, err = n1.Publish(SwarmThreatBulletin{
		BulletinID:     "blt-lan-1",
		Epoch:          1,
		TenantID:       1,
		OriginAgentID:  "lan-peer-1",
		OriginHostname: "lan-host-1",
		Severity:       "critical",
		Verdict:        "malicious",
		Indicators:     []string{"suspicious_outbound:reverse_shell_port:198.51.100.77:4444"},
		EvidenceSHA256: strings.Repeat("c", 64),
	})
	if err != nil {
		t.Fatalf("lan publish: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if recv2.Load() >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if recv2.Load() != 1 {
		t.Fatalf("lan peer 2 received %d bulletins over %s, want 1", recv2.Load(), lanIP)
	}
	t.Logf("NON-LOOPBACK LAN GOSSIP VERIFIED: %s -> %s", n1.Addr(), n2.Addr())
}

package sentinel

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
)

// BulletinSigner signs SwarmThreatBulletins with HMAC-SHA256 so endpoint agents
// cryptographically authenticate bulletins before executing a fleet sweep.
type BulletinSigner struct {
	secret []byte
}

// NewBulletinSigner creates a signer from secret (generates an ephemeral 32-byte
// key if secret is empty).
func NewBulletinSigner(secret []byte) *BulletinSigner {
	key := make([]byte, len(secret))
	copy(key, secret)
	if len(key) == 0 {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	return &BulletinSigner{secret: key}
}

// Sign computes and attaches the lowercase hex HMAC-SHA256 signature on b.
func (s *BulletinSigner) Sign(b *SwarmThreatBulletin) {
	if s == nil || b == nil {
		return
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(canonicalBulletinSigningInput(*b)))
	b.SignatureHex = hex.EncodeToString(mac.Sum(nil))
}

// Verify checks b.SignatureHex using constant-time HMAC comparison.
func (s *BulletinSigner) Verify(b SwarmThreatBulletin) error {
	if s == nil {
		return fmt.Errorf("bulletin verifier not configured")
	}
	if strings.TrimSpace(b.SignatureHex) == "" {
		return fmt.Errorf("missing bulletin signature")
	}
	got, err := hex.DecodeString(b.SignatureHex)
	if err != nil || len(got) != sha256.Size {
		return fmt.Errorf("malformed bulletin signature")
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(canonicalBulletinSigningInput(b)))
	want := mac.Sum(nil)
	if !hmac.Equal(got, want) {
		return fmt.Errorf("bulletin signature mismatch")
	}
	return nil
}

// BulletinVerifier runs inside zds-agent to verify both cryptographic signature
// and strictly monotonic swarm epochs per sender (replay/fencing protection).
type BulletinVerifier struct {
	mu               sync.Mutex
	signer           *BulletinSigner
	lastEpochByScope map[string]int64
}

// NewBulletinVerifier constructs a monotonic cryptographic verifier for an endpoint agent.
func NewBulletinVerifier(secret []byte) *BulletinVerifier {
	return &BulletinVerifier{
		signer:           NewBulletinSigner(secret),
		lastEpochByScope: make(map[string]int64),
	}
}

// VerifyAndAdvance validates signature and rejects stale or replayed epochs per sender scope
// so server bulletins (monotonic counter) and peer gossip bulletins (clock-based) never collide.
func (v *BulletinVerifier) VerifyAndAdvance(b SwarmThreatBulletin) error {
	if err := v.signer.Verify(b); err != nil {
		return err
	}
	scope := "server"
	if strings.HasPrefix(b.BulletinID, "p2p-") && strings.TrimSpace(b.OriginAgentID) != "" {
		scope = "p2p:" + b.OriginAgentID
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.lastEpochByScope == nil {
		v.lastEpochByScope = make(map[string]int64)
	}
	if b.Epoch <= v.lastEpochByScope[scope] {
		return fmt.Errorf("stale or replayed bulletin epoch %d <= %d (scope=%s)", b.Epoch, v.lastEpochByScope[scope], scope)
	}
	v.lastEpochByScope[scope] = b.Epoch
	return nil
}

func canonicalBulletinSigningInput(b SwarmThreatBulletin) string {
	return fmt.Sprintf("zds-sentinel-bulletin-v1|%s|%d|%d|%s|%s|%s|%s|%s|%t|%s",
		b.BulletinID,
		b.Epoch,
		b.TenantID,
		b.OriginAgentID,
		b.Severity,
		b.Verdict,
		b.EvidenceSHA256,
		strings.Join(b.Indicators, ","),
		b.DeployReactiveDecoy,
		b.ReactiveDecoyService,
	)
}

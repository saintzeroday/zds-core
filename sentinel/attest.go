package sentinel

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// AttestationReport is an Ed25519-signed runtime self-measurement emitted by zds-agent
// (Shirudo-aligned integrity check) so zds-core detects binary tampering or replacement.
type AttestationReport struct {
	AgentID           string            `json:"agent_id"`
	TenantID          int64             `json:"tenant_id"`
	BinaryPath        string            `json:"binary_path"`
	BinarySHA256      string            `json:"binary_sha256"`
	CanaryIntactCount int               `json:"canary_intact_count"`
	MeasuredAt        int64             `json:"measured_at"`
	AgentCert         AgentIdentityCert `json:"agent_cert"`
	SignatureHex      string            `json:"signature_hex"`
}

// MeasureSelf computes the SHA-256 of the running executable and signs an AttestationReport
// using the agent's unique Ed25519 keypair.
func (s *AgentSigner) MeasureSelf(binaryPath string, canaryIntactCount int) (AttestationReport, error) {
	if s == nil {
		return AttestationReport{}, fmt.Errorf("agent signer required for self-attestation")
	}
	if strings.TrimSpace(binaryPath) == "" {
		p, err := os.Executable()
		if err != nil {
			return AttestationReport{}, fmt.Errorf("resolve executable path: %w", err)
		}
		binaryPath = p
	}
	digest, err := fileSHA256(binaryPath)
	if err != nil {
		return AttestationReport{}, fmt.Errorf("hash executable %s: %w", binaryPath, err)
	}
	rep := AttestationReport{
		AgentID:           s.cert.AgentID,
		TenantID:          s.cert.TenantID,
		BinaryPath:        binaryPath,
		BinarySHA256:      digest,
		CanaryIntactCount: canaryIntactCount,
		MeasuredAt:        time.Now().UTC().Unix(),
		AgentCert:         s.cert,
	}
	sig := ed25519.Sign(s.priv, []byte(canonicalAttestationInput(rep)))
	rep.SignatureHex = hex.EncodeToString(sig)
	return rep, nil
}

func canonicalAttestationInput(r AttestationReport) string {
	return fmt.Sprintf("zds-sentinel-attest-v1|%s|%d|%s|%d|%d",
		r.AgentID, r.TenantID, r.BinarySHA256, r.CanaryIntactCount, r.MeasuredAt)
}

// AttestationRegistry runs on zds-core to pin each enrolled agent's expected binary
// SHA-256 and detect unauthorized runtime binary modification or agent subversion.
type AttestationRegistry struct {
	mu           sync.Mutex
	caPub        ed25519.PublicKey
	pinnedBinary map[string]string // agentID -> enrolled SHA-256
	lastSeen     map[string]int64  // agentID -> last measured_at unix
	nowFn        func() time.Time
}

// NewAttestationRegistry constructs an Ed25519-backed agent integrity verifier.
func NewAttestationRegistry(caPub ed25519.PublicKey) *AttestationRegistry {
	return &AttestationRegistry{
		caPub:        caPub,
		pinnedBinary: make(map[string]string),
		lastSeen:     make(map[string]int64),
		nowFn:        func() time.Time { return time.Now().UTC() },
	}
}

// VerifyAndRecord checks CA cert + Ed25519 signature + binary hash consistency.
// First valid attestation pins the agent's binary digest; any subsequent change
// returns tamperDetected=true.
func (a *AttestationRegistry) VerifyAndRecord(rep AttestationReport) (tamperDetected bool, err error) {
	now := a.nowFn().Unix()
	pub, err := VerifyAgentCert(a.caPub, rep.AgentCert, now)
	if err != nil {
		return false, fmt.Errorf("invalid attestation cert: %w", err)
	}
	if rep.AgentCert.AgentID != rep.AgentID || rep.AgentCert.TenantID != rep.TenantID {
		return false, fmt.Errorf("attestation identity mismatch")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(rep.SignatureHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false, fmt.Errorf("malformed attestation signature")
	}
	if !ed25519.Verify(pub, []byte(canonicalAttestationInput(rep)), sig) {
		return false, fmt.Errorf("attestation signature mismatch")
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if prev, ok := a.lastSeen[rep.AgentID]; ok && rep.MeasuredAt < prev {
		return false, fmt.Errorf("stale attestation timestamp %d < %d", rep.MeasuredAt, prev)
	}
	a.lastSeen[rep.AgentID] = rep.MeasuredAt

	pinned, exists := a.pinnedBinary[rep.AgentID]
	if !exists {
		a.pinnedBinary[rep.AgentID] = rep.BinarySHA256
		return false, nil
	}
	if pinned != rep.BinarySHA256 {
		return true, fmt.Errorf("agent_tamper_detected: binary sha256 changed %s -> %s", pinned[:16], rep.BinarySHA256[:16])
	}
	return false, nil
}

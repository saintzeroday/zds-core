package sentinel

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// AgentIdentityCert is a CA-signed Ed25519 identity certificate binding one
// zds-agent's unique public key to its AgentID and TenantID. Compromising one
// endpoint cannot spoof another agent's identity or forge server ContainmentOrders.
type AgentIdentityCert struct {
	AgentID        string `json:"agent_id"`
	TenantID       int64  `json:"tenant_id"`
	PublicKeyHex   string `json:"public_key_hex"`
	IssuedAt       int64  `json:"issued_at"`
	ExpiresAt      int64  `json:"expires_at"`
	CASignatureHex string `json:"ca_signature_hex"`
}

// SwarmAuthority is the server-only Ed25519 Root CA and Containment Order signer.
// Its private key NEVER leaves zds-core; endpoint agents only receive PublicKey().
type SwarmAuthority struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

// NewSwarmAuthority generates a fresh Ed25519 SwarmAuthority keypair (or loads from
// a 32-byte seed when provided).
func NewSwarmAuthority(seed []byte) (*SwarmAuthority, error) {
	if len(seed) == ed25519.SeedSize {
		priv := ed25519.NewKeyFromSeed(seed)
		return &SwarmAuthority{
			pub:  priv.Public().(ed25519.PublicKey),
			priv: priv,
		}, nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate swarm authority keypair: %w", err)
	}
	return &SwarmAuthority{pub: pub, priv: priv}, nil
}

// PublicKey returns a copy of the authority's Ed25519 public key for distribution to agents.
func (a *SwarmAuthority) PublicKey() ed25519.PublicKey {
	cp := make(ed25519.PublicKey, len(a.pub))
	copy(cp, a.pub)
	return cp
}

// IssueAgentIdentity mints a unique per-agent Ed25519 keypair and CA-signed certificate.
func (a *SwarmAuthority) IssueAgentIdentity(agentID string, tenantID int64, ttl time.Duration) (*AgentSigner, error) {
	if strings.TrimSpace(agentID) == "" || tenantID <= 0 {
		return nil, fmt.Errorf("agent_id and positive tenant_id required for identity cert")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate agent keypair: %w", err)
	}
	now := time.Now().UTC().Unix()
	cert := AgentIdentityCert{
		AgentID:      agentID,
		TenantID:     tenantID,
		PublicKeyHex: hex.EncodeToString(pub),
		IssuedAt:     now,
		ExpiresAt:    now + int64(ttl.Seconds()),
	}
	sig := ed25519.Sign(a.priv, []byte(canonicalCertInput(cert)))
	cert.CASignatureHex = hex.EncodeToString(sig)
	return &AgentSigner{
		cert: cert,
		pub:  pub,
		priv: priv,
	}, nil
}

// SignContainmentOrder signs an operator-approved ContainmentOrder using the server-only
// Ed25519 private key so compromised endpoints can never forge containment orders.
func (a *SwarmAuthority) SignContainmentOrder(order *ContainmentOrder) {
	if a == nil || order == nil {
		return
	}
	if order.IssuedAt == 0 {
		order.IssuedAt = time.Now().UTC().Unix()
	}
	if order.ExpiresAt == 0 {
		order.ExpiresAt = order.IssuedAt + int64(defaultOrderTTL.Seconds())
	}
	sig := ed25519.Sign(a.priv, []byte(canonicalContainmentInput(*order)))
	order.SignatureAlg = "ed25519"
	order.SignatureHex = hex.EncodeToString(sig)
}

// VerifyContainmentOrderEd25519 verifies an Ed25519-signed ContainmentOrder using only
// the server's public key.
func VerifyContainmentOrderEd25519(caPub ed25519.PublicKey, order ContainmentOrder) error {
	if len(caPub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid containment authority public key")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(order.SignatureHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("malformed ed25519 containment signature")
	}
	if !ed25519.Verify(caPub, []byte(canonicalContainmentInput(order)), sig) {
		return fmt.Errorf("ed25519 containment signature mismatch")
	}
	return nil
}

// VerifyAgentCert checks that cert was signed by caPub and has not expired.
func VerifyAgentCert(caPub ed25519.PublicKey, cert AgentIdentityCert, nowUnix int64) (ed25519.PublicKey, error) {
	if len(caPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid swarm CA public key")
	}
	if strings.TrimSpace(cert.AgentID) == "" || cert.TenantID <= 0 {
		return nil, fmt.Errorf("incomplete agent identity certificate")
	}
	if cert.ExpiresAt <= 0 || nowUnix > cert.ExpiresAt {
		return nil, fmt.Errorf("agent identity certificate expired")
	}
	caSig, err := hex.DecodeString(strings.TrimSpace(cert.CASignatureHex))
	if err != nil || len(caSig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("malformed CA signature on agent cert")
	}
	if !ed25519.Verify(caPub, []byte(canonicalCertInput(cert)), caSig) {
		return nil, fmt.Errorf("agent cert CA signature mismatch")
	}
	agentPub, err := hex.DecodeString(strings.TrimSpace(cert.PublicKeyHex))
	if err != nil || len(agentPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("malformed agent ed25519 public key")
	}
	return ed25519.PublicKey(agentPub), nil
}

// AgentSigner holds one endpoint agent's unique Ed25519 private key and CA certificate.
type AgentSigner struct {
	cert AgentIdentityCert
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

// Cert returns the agent's CA-signed identity certificate.
func (s *AgentSigner) Cert() AgentIdentityCert {
	return s.cert
}

// SignBulletin signs a SwarmThreatBulletin with this agent's unique Ed25519 key
// and binds its CA-signed identity certificate (preventing Sybil spoofing).
func (s *AgentSigner) SignBulletin(b *SwarmThreatBulletin) error {
	if s == nil || b == nil {
		return fmt.Errorf("nil signer or bulletin")
	}
	if b.OriginAgentID != "" && b.OriginAgentID != s.cert.AgentID {
		return fmt.Errorf("agent %q cannot sign bulletin claiming origin %q", s.cert.AgentID, b.OriginAgentID)
	}
	b.OriginAgentID = s.cert.AgentID
	b.TenantID = s.cert.TenantID
	certCopy := s.cert
	b.OriginCert = &certCopy
	sig := ed25519.Sign(s.priv, []byte(canonicalBulletinSigningInput(*b)))
	b.SignatureHex = hex.EncodeToString(sig)
	return nil
}

// VerifyAsymmetricBulletin verifies CA cert chain, tenant/agent binding, and Ed25519 bulletin signature.
func VerifyAsymmetricBulletin(caPub ed25519.PublicKey, b SwarmThreatBulletin, nowUnix int64) error {
	if b.OriginCert == nil {
		return fmt.Errorf("missing origin identity certificate")
	}
	agentPub, err := VerifyAgentCert(caPub, *b.OriginCert, nowUnix)
	if err != nil {
		return err
	}
	if b.OriginCert.AgentID != b.OriginAgentID {
		return fmt.Errorf("sybil mismatch: cert agent %q != bulletin origin %q", b.OriginCert.AgentID, b.OriginAgentID)
	}
	if b.OriginCert.TenantID != b.TenantID {
		return fmt.Errorf("tenant mismatch: cert tenant %d != bulletin tenant %d", b.OriginCert.TenantID, b.TenantID)
	}
	sig, err := hex.DecodeString(strings.TrimSpace(b.SignatureHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("malformed ed25519 bulletin signature")
	}
	if !ed25519.Verify(agentPub, []byte(canonicalBulletinSigningInput(b)), sig) {
		return fmt.Errorf("ed25519 bulletin signature mismatch")
	}
	return nil
}

func canonicalCertInput(c AgentIdentityCert) string {
	return fmt.Sprintf("zds-sentinel-cert-v1|%s|%d|%s|%d|%d",
		c.AgentID, c.TenantID, c.PublicKeyHex, c.IssuedAt, c.ExpiresAt)
}

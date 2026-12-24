package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

// PrincipalKind distinguishes identities at the existing authentication boundary.
type PrincipalKind string

const (
	PrincipalHuman        PrincipalKind = "human"
	PrincipalService      PrincipalKind = "service"
	PrincipalAgent        PrincipalKind = "agent"
	PrincipalTool         PrincipalKind = "tool"
	MaxStagingIdentityTTL               = 15 * time.Minute
	MaxStagingTokenBytes                = 4096
)

// StagingPrincipal is trusted operator policy, never derived from an assertion.
type StagingPrincipal struct {
	Kind PrincipalKind `json:"kind"`
	Role string        `json:"role"`
}

// StagingIdentityEvent deliberately excludes tokens, email and provider errors.
type StagingIdentityEvent struct {
	Operation   string        `json:"operation"`
	Decision    string        `json:"decision"`
	Category    string        `json:"category"`
	UserID      int64         `json:"user_id,omitempty"`
	TenantID    int64         `json:"tenant_id"`
	Kind        PrincipalKind `json:"kind,omitempty"`
	AssertionID string        `json:"assertion_id,omitempty"`
	Environment string        `json:"environment"`
}

// StagingVerifierConfig extends the existing JWT/User model. Callbacks must be
// concurrency-safe and consult current durable state. The secret must be random
// and dedicated to staging; do not reuse the legacy auth manager's JWT secret.
type StagingVerifierConfig struct {
	Secret      []byte
	TenantID    int64
	Environment string
	Issuer      string
	Audience    string
	MaxTTL      time.Duration
	Principals  map[int64]StagingPrincipal
	ResolveUser func(context.Context, int64) (*User, error)
	IsRevoked   func(context.Context, string) (bool, error)
	Audit       func(context.Context, StagingIdentityEvent) error
}

type StagingVerifier struct{ cfg StagingVerifierConfig }

// StagingIdentity includes only safe user fields. Authorization must still use
// existing role/Authority checks; authentication does not grant task authority.
type StagingIdentity struct {
	User   *User
	Claims Claims
}

func validPrincipalKind(k PrincipalKind) bool {
	return k == PrincipalHuman || k == PrincipalService || k == PrincipalAgent || k == PrincipalTool
}

func validStagingLabel(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_.:/", c)) {
			return false
		}
	}
	return true
}

func NewStagingVerifier(cfg StagingVerifierConfig) (*StagingVerifier, error) {
	if len(cfg.Secret) < 32 || cfg.TenantID <= 0 || !validStagingLabel(cfg.Environment) || !validStagingLabel(cfg.Issuer) || !validStagingLabel(cfg.Audience) || cfg.MaxTTL < time.Second || cfg.MaxTTL > MaxStagingIdentityTTL || cfg.MaxTTL%time.Second != 0 || len(cfg.Principals) == 0 || cfg.ResolveUser == nil || cfg.IsRevoked == nil || cfg.Audit == nil {
		return nil, errors.New("invalid staging identity configuration")
	}
	principals := make(map[int64]StagingPrincipal, len(cfg.Principals))
	for id, p := range cfg.Principals {
		_, validRole := rolePermissions[p.Role]
		if id <= 0 || !validPrincipalKind(p.Kind) || !validRole || p.Kind != PrincipalHuman && p.Role == RoleAdmin {
			return nil, errors.New("invalid staging principal policy")
		}
		principals[id] = p
	}
	cfg.Secret = append([]byte(nil), cfg.Secret...)
	cfg.Principals = principals
	return &StagingVerifier{cfg: cfg}, nil
}

func (v *StagingVerifier) event(operation string) StagingIdentityEvent {
	return StagingIdentityEvent{Operation: operation, Decision: "DENY", TenantID: v.cfg.TenantID, Environment: v.cfg.Environment}
}

func (v *StagingVerifier) deny(ctx context.Context, event StagingIdentityEvent, category string) error {
	event.Decision, event.Category = "DENY", category
	if err := v.cfg.Audit(ctx, event); err != nil {
		return errors.New("staging identity audit unavailable")
	}
	return errors.New("staging identity denied: " + category)
}

func (v *StagingVerifier) currentUser(ctx context.Context, id int64, p StagingPrincipal) (*User, bool) {
	u, err := v.cfg.ResolveUser(ctx, id)
	if err != nil || u == nil || u.ID != id || u.TenantID != v.cfg.TenantID || u.Status != StatusActive || u.Role != p.Role || u.LockedUntil != nil && u.LockedUntil.After(time.Now()) {
		return nil, false
	}
	return &User{ID: u.ID, TenantID: u.TenantID, Role: u.Role, Status: u.Status}, true
}

// Issue is a trusted fixture/operator action, not an unauthenticated HTTP
// endpoint. Callers select only a configured user and bounded duration; role,
// principal kind and all scopes come from trusted policy/current user state.
func (v *StagingVerifier) Issue(ctx context.Context, userID int64, ttl time.Duration) (string, error) {
	event := v.event("issue")
	if ctx.Err() != nil {
		return "", v.deny(ctx, event, "context")
	}
	p, ok := v.cfg.Principals[userID]
	if !ok {
		return "", v.deny(ctx, event, "principal")
	}
	event.UserID, event.Kind = userID, p.Kind
	if ttl < time.Second || ttl > v.cfg.MaxTTL || ttl%time.Second != 0 {
		return "", v.deny(ctx, event, "lifetime")
	}
	if _, ok := v.currentUser(ctx, userID, p); !ok {
		return "", v.deny(ctx, event, "inactive")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", v.deny(ctx, event, "random")
	}
	event.AssertionID = hex.EncodeToString(id[:])
	revoked, err := v.cfg.IsRevoked(ctx, event.AssertionID)
	if err != nil || revoked {
		return "", v.deny(ctx, event, "revoked")
	}
	now := time.Now().Unix()
	claims := Claims{UserID: userID, TenantID: v.cfg.TenantID, Role: p.Role, ExpiresAt: now + int64(ttl/time.Second), IssuedAt: now, AssertionID: event.AssertionID, PrincipalKind: p.Kind, Environment: v.cfg.Environment, Issuer: v.cfg.Issuer, Audience: v.cfg.Audience}
	token, err := GenerateJWT(claims, v.cfg.Secret)
	if err != nil {
		return "", v.deny(ctx, event, "signing")
	}
	event.Decision, event.Category = "ALLOW", "issued"
	if err := v.cfg.Audit(ctx, event); err != nil {
		return "", errors.New("staging identity audit unavailable")
	}
	return token, nil
}

// Verify requires an explicit expected principal kind. Tokens from another
// tenant, environment, issuer, audience or identity category cannot substitute
// for one another (RFC 8725 sections 3.8–3.12). No legacy credential fallback is
// part of this API. Registry and current-user roles must exactly match claims.
func (v *StagingVerifier) Verify(ctx context.Context, token string, requiredKind PrincipalKind) (*StagingIdentity, error) {
	event := v.event("verify")
	if ctx.Err() != nil {
		return nil, v.deny(ctx, event, "context")
	}
	if !validPrincipalKind(requiredKind) {
		return nil, v.deny(ctx, event, "kind")
	}
	if len(token) == 0 || len(token) > MaxStagingTokenBytes {
		return nil, v.deny(ctx, event, "assertion")
	}
	// Reuse existing constant-time HS256 signature verification. Its permissive
	// legacy claims decoding never reaches authorization: strict decoding follows.
	if _, err := ValidateJWT(token, v.cfg.Secret); err != nil {
		return nil, v.deny(ctx, event, "assertion")
	}
	parts := strings.Split(token, ".")
	headerBytes, hErr := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	payloadBytes, pErr := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	var header jwtHeader
	var claims Claims
	if hErr != nil || pErr != nil || decodeStagingObject(headerBytes, &header, "alg", "typ") != nil || header.Alg != "HS256" || header.Typ != "JWT" || decodeStagingObject(payloadBytes, &claims, "user_id", "tenant_id", "role", "email", "exp", "iat", "jti", "principal_kind", "environment", "iss", "aud") != nil {
		return nil, v.deny(ctx, event, "assertion")
	}
	if claims.TenantID != v.cfg.TenantID || claims.Environment != v.cfg.Environment || claims.Issuer != v.cfg.Issuer || claims.Audience != v.cfg.Audience {
		return nil, v.deny(ctx, event, "scope")
	}
	p, ok := v.cfg.Principals[claims.UserID]
	if !ok || p.Kind != requiredKind || claims.PrincipalKind != requiredKind || claims.Role != p.Role || claims.Email != "" {
		return nil, v.deny(ctx, event, "principal")
	}
	event.UserID, event.Kind = claims.UserID, p.Kind
	id, err := hex.DecodeString(claims.AssertionID)
	if err != nil || len(id) != 16 || hex.EncodeToString(id) != claims.AssertionID {
		return nil, v.deny(ctx, event, "assertion_id")
	}
	event.AssertionID = claims.AssertionID
	now := time.Now().Unix()
	if claims.IssuedAt <= 0 || claims.IssuedAt > now || claims.ExpiresAt <= now || claims.ExpiresAt <= claims.IssuedAt || claims.ExpiresAt-claims.IssuedAt > int64(v.cfg.MaxTTL/time.Second) {
		return nil, v.deny(ctx, event, "lifetime")
	}
	u, ok := v.currentUser(ctx, claims.UserID, p)
	if !ok {
		return nil, v.deny(ctx, event, "inactive")
	}
	revoked, err := v.cfg.IsRevoked(ctx, claims.AssertionID)
	if err != nil || revoked {
		return nil, v.deny(ctx, event, "revoked")
	}
	event.Decision, event.Category = "ALLOW", "verified"
	if err := v.cfg.Audit(ctx, event); err != nil {
		return nil, errors.New("staging identity audit unavailable")
	}
	return &StagingIdentity{User: u, Claims: claims}, nil
}

// Reject duplicate, unknown or case-folded keys, non-UTF8 data and trailing
// documents before decoding. All staging header/claim members are scalar.
func decodeStagingObject(data []byte, dst any, fields ...string) error {
	if !utf8.Valid(data) {
		return errors.New("invalid assertion encoding")
	}
	allowed := make(map[string]bool, len(fields))
	for _, field := range fields {
		allowed[field] = true
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return errors.New("invalid assertion object")
	}
	seen := make(map[string]bool)
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok || !allowed[name] || seen[name] {
			return errors.New("invalid assertion member")
		}
		seen[name] = true
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return errors.New("invalid assertion value")
		}
	}
	if _, err := dec.Token(); err != nil {
		return errors.New("invalid assertion object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("invalid assertion trailing content")
	}
	return json.Unmarshal(data, dst)
}

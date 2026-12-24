package auth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ExternalPrincipal is trusted subject mapping, not a grant from token content.
type ExternalPrincipal struct {
	UserID         int64         `json:"user_id"`
	Kind           PrincipalKind `json:"kind"`
	Role           string        `json:"role"`
	RequiredGroups []string      `json:"required_groups,omitempty"`
}

// ExternalVerifierConfig selects a single issuer and HTTPS JWKS endpoint. All
// callbacks are mandatory and must consult current policy/durable state. A
// revocation lookup error denies authentication, including when keys are cached.
type ExternalVerifierConfig struct {
	Issuer, Audience, JWKSURL string
	RootCAs                   *x509.CertPool
	TenantID                  int64
	Environment               string
	MaxTTL, CacheTTL          time.Duration
	Subjects                  map[string]ExternalPrincipal
	ResolveUser               func(context.Context, int64) (*User, error)
	IsRevoked                 func(context.Context, string) (bool, error)
	IsKeyRevoked              func(context.Context, string) (bool, error)
	Audit                     func(context.Context, StagingIdentityEvent) error
}

type ExternalVerifier struct {
	cfg                 ExternalVerifierConfig
	client              *http.Client
	mu                  sync.Mutex
	keys                map[string]*rsa.PublicKey
	expires, retryAfter time.Time
	now                 func() time.Time
}

// ExternalTokenClaims is the explicit JWT profile accepted by this adapter.
// Audience accepts the JWT standard's string and array forms on input.
type ExternalTokenClaims struct {
	Subject     string        `json:"sub"`
	Issuer      string        `json:"iss"`
	Audience    any           `json:"aud"`
	AssertionID string        `json:"jti"`
	IssuedAt    int64         `json:"iat"`
	NotBefore   int64         `json:"nbf"`
	ExpiresAt   int64         `json:"exp"`
	TenantID    int64         `json:"tenant_id"`
	Environment string        `json:"environment"`
	Kind        PrincipalKind `json:"principal_kind"`
	Role        string        `json:"role"`
	Groups      []string      `json:"groups,omitempty"`
}

type externalHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// PublicJWK contains public material only. No private key fields are accepted.
type PublicJWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}
type PublicJWKS struct {
	Keys []PublicJWK `json:"keys"`
}

func externalURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && len(s) <= 2048 && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && u.RawQuery == ""
}

func NewExternalVerifier(cfg ExternalVerifierConfig) (*ExternalVerifier, error) {
	if !externalURL(cfg.Issuer) || !externalURL(cfg.JWKSURL) || !validStagingLabel(cfg.Audience) || cfg.TenantID <= 0 || !validStagingLabel(cfg.Environment) || cfg.MaxTTL < time.Second || cfg.MaxTTL > MaxStagingIdentityTTL || cfg.MaxTTL%time.Second != 0 || cfg.CacheTTL < time.Second || cfg.CacheTTL > time.Minute || len(cfg.Subjects) == 0 || len(cfg.Subjects) > 1024 || cfg.ResolveUser == nil || cfg.IsRevoked == nil || cfg.IsKeyRevoked == nil || cfg.Audit == nil {
		return nil, errors.New("invalid external identity configuration")
	}
	subjects := make(map[string]ExternalPrincipal, len(cfg.Subjects))
	for sub, p := range cfg.Subjects {
		_, roleOK := rolePermissions[p.Role]
		if !validStagingLabel(sub) || p.UserID <= 0 || !validPrincipalKind(p.Kind) || !roleOK || p.Kind != PrincipalHuman && p.Role == RoleAdmin || len(p.RequiredGroups) > 32 {
			return nil, errors.New("invalid external principal mapping")
		}
		for _, group := range p.RequiredGroups {
			if !validStagingLabel(group) {
				return nil, errors.New("invalid external group mapping")
			}
		}
		p.RequiredGroups = slices.Clone(p.RequiredGroups)
		subjects[sub] = p
	}
	cfg.Subjects = subjects
	if cfg.RootCAs != nil {
		cfg.RootCAs = cfg.RootCAs.Clone()
	}
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs}, TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 3 * time.Second, MaxResponseHeaderBytes: 16 << 10, DisableCompression: true, MaxIdleConns: 2, IdleConnTimeout: time.Minute}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("identity redirect denied") }}
	return &ExternalVerifier{cfg: cfg, client: client, now: time.Now}, nil
}

func (v *ExternalVerifier) deny(ctx context.Context, ev StagingIdentityEvent, category string) error {
	ev.Decision, ev.Category = "DENY", category
	if v.cfg.Audit(ctx, ev) != nil {
		return errors.New("external identity audit unavailable")
	}
	return errors.New("external identity denied: " + category)
}

func audienceMatches(a any, expected string) bool {
	switch a := a.(type) {
	case string:
		return a == expected
	case []any:
		if len(a) == 0 || len(a) > 16 {
			return false
		}
		found := false
		seen := map[string]bool{}
		for _, item := range a {
			s, ok := item.(string)
			if !ok || !validStagingLabel(s) || seen[s] {
				return false
			}
			seen[s] = true
			found = found || s == expected
		}
		return found
	case []string:
		return audienceMatches(stringsToAny(a), expected)
	}
	return false
}
func stringsToAny(a []string) []any {
	b := make([]any, len(a))
	for i, s := range a {
		b[i] = s
	}
	return b
}

// Verify authenticates into the existing Core User/Claims boundary; Authority
// and role permissions still authorize each requested operation separately.
func (v *ExternalVerifier) Verify(ctx context.Context, token string, kind PrincipalKind) (*StagingIdentity, error) {
	ev := StagingIdentityEvent{Operation: "external_verify", TenantID: v.cfg.TenantID, Environment: v.cfg.Environment}
	deny := func(category string) (*StagingIdentity, error) { return nil, v.deny(ctx, ev, category) }
	if ctx.Err() != nil {
		return deny("context")
	}
	if !validPrincipalKind(kind) || len(token) == 0 || len(token) > 16384 {
		return deny("assertion")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return deny("assertion")
	}
	hb, he := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	pb, pe := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	sig, se := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	var h externalHeader
	var c ExternalTokenClaims
	if he != nil || pe != nil || se != nil || decodeStagingObject(hb, &h, "alg", "typ", "kid") != nil || h.Alg != "RS256" || h.Typ != "JWT" || !validStagingLabel(h.Kid) || decodeStagingObject(pb, &c, "sub", "iss", "aud", "jti", "iat", "nbf", "exp", "tenant_id", "environment", "principal_kind", "role", "groups") != nil {
		return deny("assertion")
	}
	key, err := v.key(ctx, h.Kid)
	if err != nil {
		return deny("jwks")
	}
	hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, hash[:], sig) != nil {
		return deny("signature")
	}
	revoked, err := v.cfg.IsKeyRevoked(ctx, h.Kid)
	if err != nil || revoked {
		return deny("key_revoked")
	}
	if c.Issuer != v.cfg.Issuer || !audienceMatches(c.Audience, v.cfg.Audience) || c.TenantID != v.cfg.TenantID || c.Environment != v.cfg.Environment {
		return deny("scope")
	}
	p, ok := v.cfg.Subjects[c.Subject]
	if !ok || c.Kind != kind || p.Kind != kind || c.Role != p.Role || len(c.Groups) > 32 {
		return deny("principal")
	}
	for _, g := range c.Groups {
		if !validStagingLabel(g) {
			return deny("groups")
		}
	}
	for _, g := range p.RequiredGroups {
		if !slices.Contains(c.Groups, g) {
			return deny("groups")
		}
	}
	ev.UserID, ev.Kind = p.UserID, p.Kind
	if !validStagingLabel(c.AssertionID) {
		return deny("assertion_id")
	}
	ev.AssertionID = c.AssertionID
	now := v.now()
	if c.IssuedAt <= 0 || c.IssuedAt > now.Unix() || c.NotBefore <= 0 || c.NotBefore > now.Unix() || c.NotBefore < c.IssuedAt || c.NotBefore >= c.ExpiresAt || c.ExpiresAt <= now.Unix() || c.ExpiresAt <= c.IssuedAt || c.ExpiresAt-c.IssuedAt > int64(v.cfg.MaxTTL/time.Second) {
		return deny("lifetime")
	}
	u, err := v.cfg.ResolveUser(ctx, p.UserID)
	if err != nil || u == nil || u.ID != p.UserID || u.TenantID != v.cfg.TenantID || u.Role != p.Role || u.Status != StatusActive || u.LockedUntil != nil && u.LockedUntil.After(now) {
		return deny("inactive")
	}
	revoked, err = v.cfg.IsRevoked(ctx, c.AssertionID)
	if err != nil || revoked {
		return deny("revoked")
	}
	ev.Decision, ev.Category = "ALLOW", "verified"
	if v.cfg.Audit(ctx, ev) != nil {
		return nil, errors.New("external identity audit unavailable")
	}
	return &StagingIdentity{User: &User{ID: u.ID, TenantID: u.TenantID, Role: u.Role, Status: u.Status}, Claims: Claims{UserID: u.ID, TenantID: u.TenantID, Role: u.Role, IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt, AssertionID: c.AssertionID, PrincipalKind: kind, Environment: c.Environment, Issuer: c.Issuer, Audience: v.cfg.Audience}}, nil
}

func parsePublicJWK(j PublicJWK) (*rsa.PublicKey, error) {
	if j.Kty != "RSA" || j.Use != "sig" || j.Alg != "RS256" || !validStagingLabel(j.Kid) {
		return nil, errors.New("invalid verification key")
	}
	n, ne := base64.RawURLEncoding.Strict().DecodeString(j.N)
	e, ee := base64.RawURLEncoding.Strict().DecodeString(j.E)
	if ne != nil || ee != nil || len(n) < 256 || len(n) > 512 || n[0] == 0 || len(e) == 0 || len(e) > 4 || e[0] == 0 {
		return nil, errors.New("invalid rsa key")
	}
	ni := new(big.Int).SetBytes(n)
	ei := new(big.Int).SetBytes(e).Int64()
	if ni.BitLen() < 2048 || ni.BitLen() > 4096 || ni.Bit(0) != 1 || ei < 3 || ei > 2147483647 || ei%2 == 0 {
		return nil, errors.New("invalid rsa parameters")
	}
	return &rsa.PublicKey{N: ni, E: int(ei)}, nil
}

func (v *ExternalVerifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	if now.Before(v.expires) {
		if k := v.keys[kid]; k != nil {
			return k, nil
		}
	}
	if now.Before(v.retryAfter) {
		return nil, errors.New("jwks refresh bounded")
	}
	v.retryAfter = now.Add(time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, errors.New("jwks unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("jwks status")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(b) > 65536 {
		return nil, errors.New("jwks body")
	}
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if decodeStagingObject(b, &raw, "keys") != nil || len(raw.Keys) == 0 || len(raw.Keys) > 32 {
		return nil, errors.New("jwks document")
	}
	keys := make(map[string]*rsa.PublicKey, len(raw.Keys))
	for _, r := range raw.Keys {
		var j PublicJWK
		if decodeStagingObject(r, &j, "kty", "use", "alg", "kid", "n", "e") != nil {
			return nil, errors.New("jwks member")
		}
		k, err := parsePublicJWK(j)
		if err != nil || keys[j.Kid] != nil {
			return nil, errors.New("jwks key")
		}
		keys[j.Kid] = k
	}
	ttl := v.cfg.CacheTTL
	for _, part := range strings.Split(resp.Header.Get("Cache-Control"), ",") {
		part = strings.TrimSpace(part)
		if part == "no-store" || part == "no-cache" {
			ttl = 0
		}
		if strings.HasPrefix(part, "max-age=") {
			s, e := strconv.ParseInt(strings.TrimPrefix(part, "max-age="), 10, 64)
			if e != nil || s < 0 || s > 86400 {
				return nil, errors.New("jwks cache policy")
			}
			if d := time.Duration(s) * time.Second; d < ttl {
				ttl = d
			}
		}
	}
	if age := resp.Header.Get("Age"); age != "" {
		s, e := strconv.ParseInt(age, 10, 64)
		if e != nil || s < 0 || s > 86400 {
			return nil, errors.New("jwks age")
		}
		ttl -= time.Duration(s) * time.Second
		if ttl <= 0 {
			return nil, errors.New("jwks stale")
		}
	}
	v.keys, v.expires = keys, now.Add(ttl)
	if keys[kid] == nil {
		return nil, errors.New("unknown key")
	}
	return keys[kid], nil
}

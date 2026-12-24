package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type stagingFixture struct {
	cfg     StagingVerifierConfig
	users   map[int64]*User
	revoked map[string]bool
	events  []StagingIdentityEvent
	mu      sync.Mutex
}

func newStagingFixture(t *testing.T) *stagingFixture {
	t.Helper()
	f := &stagingFixture{users: map[int64]*User{}, revoked: map[string]bool{}}
	f.cfg = StagingVerifierConfig{
		Secret: []byte(strings.Repeat("fixture-secret-", 3)), TenantID: 7,
		Environment: "staging", Issuer: "zds-fixture", Audience: "zds-staging",
		MaxTTL: 5 * time.Minute, Principals: map[int64]StagingPrincipal{},
	}
	for i, kind := range []PrincipalKind{PrincipalHuman, PrincipalService, PrincipalAgent, PrincipalTool} {
		id, role := int64(i+1), RoleAPIOnly
		if kind == PrincipalHuman {
			role = RoleAdmin
		}
		f.cfg.Principals[id] = StagingPrincipal{Kind: kind, Role: role}
		f.users[id] = &User{ID: id, TenantID: 7, Role: role, Status: StatusActive, PasswordHash: "private-password-hash", APIKey: "private-api-key", MFASecret: "private-mfa-secret", Email: "fixture@example.test"}
	}
	f.cfg.ResolveUser = func(_ context.Context, id int64) (*User, error) { return f.users[id], nil }
	f.cfg.IsRevoked = func(_ context.Context, id string) (bool, error) { return f.revoked[id], nil }
	f.cfg.Audit = func(_ context.Context, e StagingIdentityEvent) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.events = append(f.events, e)
		return nil
	}
	return f
}

func (f *stagingFixture) verifier(t *testing.T) *StagingVerifier {
	t.Helper()
	v, err := NewStagingVerifier(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func stagingClaims(t *testing.T, v *StagingVerifier, secret []byte, id int64) (string, Claims) {
	t.Helper()
	token, err := v.Issue(context.Background(), id, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ValidateJWT(token, secret)
	if err != nil {
		t.Fatal(err)
	}
	return token, *c
}

func TestStagingIdentityKindsAndAudit(t *testing.T) {
	f := newStagingFixture(t)
	v := f.verifier(t)
	for id, p := range f.cfg.Principals {
		t.Run(string(p.Kind), func(t *testing.T) {
			token, claims := stagingClaims(t, v, f.cfg.Secret, id)
			got, err := v.Verify(context.Background(), token, p.Kind)
			if err != nil || got.User.ID != id || got.Claims != claims {
				t.Fatalf("identity: got=%+v err=%v", got, err)
			}
			if got.User.PasswordHash != "" || got.User.APIKey != "" || got.User.MFASecret != "" || got.User.Email != "" {
				t.Fatal("identity leaked user secrets")
			}
			if p.Kind != PrincipalHuman && HasPermission(got.User.Role, ResourceWorkflows, ActionUpdate) {
				t.Fatal("fixture machine identity has workflow privilege")
			}
			for _, other := range []PrincipalKind{PrincipalHuman, PrincipalService, PrincipalAgent, PrincipalTool, ""} {
				if other != p.Kind {
					if _, err := v.Verify(context.Background(), token, other); err == nil {
						t.Fatalf("accepted kind %s as %s", p.Kind, other)
					}
				}
			}
		})
	}
	if len(f.events) != 24 {
		t.Fatalf("audit count=%d want24", len(f.events))
	}
	for _, event := range f.events {
		if event.TenantID != 7 || event.Environment != "staging" || event.Decision == "" || event.Category == "" {
			t.Fatalf("bad audit: %+v", event)
		}
	}
}

func TestStagingIdentityClaimsDenials(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Claims)
	}{
		{"tenant", func(c *Claims) { c.TenantID++ }},
		{"environment", func(c *Claims) { c.Environment = "production" }},
		{"issuer", func(c *Claims) { c.Issuer = "untrusted" }},
		{"audience", func(c *Claims) { c.Audience = "another-runtime" }},
		{"unknown-user", func(c *Claims) { c.UserID = 99 }},
		{"role", func(c *Claims) { c.Role = RoleViewer }},
		{"kind", func(c *Claims) { c.PrincipalKind = PrincipalAgent }},
		{"email", func(c *Claims) { c.Email = "private@example.test" }},
		{"missing-id", func(c *Claims) { c.AssertionID = "" }},
		{"invalid-id", func(c *Claims) { c.AssertionID = strings.Repeat("z", 32) }},
		{"expired", func(c *Claims) { c.ExpiresAt = time.Now().Unix() - 1 }},
		{"expiry-now", func(c *Claims) { c.ExpiresAt = time.Now().Unix() }},
		{"missing-expiry", func(c *Claims) { c.ExpiresAt = 0 }},
		{"missing-issued", func(c *Claims) { c.IssuedAt = 0 }},
		{"future-issued", func(c *Claims) { c.IssuedAt = time.Now().Unix() + 30 }},
		{"long-life", func(c *Claims) { c.ExpiresAt = c.IssuedAt + 901 }},
		{"reversed-life", func(c *Claims) { c.IssuedAt = c.ExpiresAt + 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newStagingFixture(t)
			v := f.verifier(t)
			_, claims := stagingClaims(t, v, f.cfg.Secret, 1)
			tc.mutate(&claims)
			token, err := GenerateJWT(claims, f.cfg.Secret)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.Verify(context.Background(), token, PrincipalHuman); err == nil {
				t.Fatal("invalid claims accepted")
			}
			if f.events[len(f.events)-1].Decision != "DENY" {
				t.Fatal("denial not audited")
			}
		})
	}
}

func stagingRawToken(header, payload []byte, secret []byte) string {
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestStagingIdentityAssertionEncoding(t *testing.T) {
	f := newStagingFixture(t)
	v := f.verifier(t)
	token, claims := stagingClaims(t, v, f.cfg.Secret, 1)
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte(`{"alg":"HS256","typ":"JWT"}`)
	withField := func(s string) []byte {
		return append(append([]byte(nil), payload[:len(payload)-1]...), []byte(","+s+"}")...)
	}
	cases := map[string]string{
		"bad-signature":     token[:len(token)-8] + "AAAAAAAA",
		"wrong-key":         stagingRawToken(header, payload, []byte(strings.Repeat("wrong-secret", 3))),
		"none":              stagingRawToken([]byte(`{"alg":"none","typ":"JWT"}`), payload, f.cfg.Secret),
		"wrong-type":        stagingRawToken([]byte(`{"alg":"HS256","typ":"other"}`), payload, f.cfg.Secret),
		"duplicate-header":  stagingRawToken([]byte(`{"alg":"HS256","alg":"HS256","typ":"JWT"}`), payload, f.cfg.Secret),
		"unknown-header":    stagingRawToken([]byte(`{"alg":"HS256","typ":"JWT","kid":"untrusted"}`), payload, f.cfg.Secret),
		"duplicate-role":    stagingRawToken(header, withField(`"role":"admin"`), f.cfg.Secret),
		"case-fold-role":    stagingRawToken(header, withField(`"ROLE":"admin"`), f.cfg.Secret),
		"escaped-duplicate": stagingRawToken(header, withField(`"\u0072ole":"admin"`), f.cfg.Secret),
		"unknown-claim":     stagingRawToken(header, withField(`"extra":true`), f.cfg.Secret),
		"null-claim":        stagingRawToken(header, bytesReplace(payload, `"email":""`, `"email":null`), f.cfg.Secret),
		"trailing-object":   stagingRawToken(header, append(append([]byte(nil), payload...), []byte(`{}`)...), f.cfg.Secret),
		"non-utf8":          stagingRawToken(header, withField("\"extra\":\"\xff\""), f.cfg.Secret),
		"too-large":         strings.Repeat("A", MaxStagingTokenBytes+1),
		"empty":             "", "malformed": "a.b", "invalid-encoding": "a.b.c",
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(context.Background(), bad, PrincipalHuman); err == nil {
				t.Fatal("invalid assertion accepted")
			}
		})
	}
}

func bytesReplace(b []byte, old, replacement string) []byte {
	return []byte(strings.Replace(string(b), old, replacement, 1))
}

func TestStagingIdentityCurrentState(t *testing.T) {
	cases := []struct {
		name   string
		change func(*stagingFixture, Claims)
	}{
		{"disabled", func(f *stagingFixture, c Claims) { f.users[1].Status = StatusDisabled }},
		{"locked", func(f *stagingFixture, c Claims) { until := time.Now().Add(time.Hour); f.users[1].LockedUntil = &until }},
		{"role-changed", func(f *stagingFixture, c Claims) { f.users[1].Role = RoleViewer }},
		{"tenant-changed", func(f *stagingFixture, c Claims) { f.users[1].TenantID++ }},
		{"subject-changed", func(f *stagingFixture, c Claims) { f.users[1].ID++ }},
		{"missing-user", func(f *stagingFixture, c Claims) { delete(f.users, 1) }},
		{"revoked", func(f *stagingFixture, c Claims) { f.revoked[c.AssertionID] = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newStagingFixture(t)
			v := f.verifier(t)
			token, claims := stagingClaims(t, v, f.cfg.Secret, 1)
			tc.change(f, claims)
			if _, err := v.Verify(context.Background(), token, PrincipalHuman); err == nil {
				t.Fatal("changed state accepted")
			}
		})
	}
}

func TestStagingIdentityDependenciesFailClosed(t *testing.T) {
	for _, name := range []string{"user-error", "revocation-error", "audit-error", "canceled"} {
		t.Run(name, func(t *testing.T) {
			f := newStagingFixture(t)
			v := f.verifier(t)
			token, _ := stagingClaims(t, v, f.cfg.Secret, 1)
			ctx := context.Background()
			switch name {
			case "user-error":
				f.cfg.ResolveUser = func(context.Context, int64) (*User, error) { return nil, errors.New("private-source-error") }
			case "revocation-error":
				f.cfg.IsRevoked = func(context.Context, string) (bool, error) { return false, errors.New("private-source-error") }
			case "audit-error":
				f.cfg.Audit = func(context.Context, StagingIdentityEvent) error { return errors.New("private-source-error") }
			case "canceled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			}
			v = f.verifier(t)
			if _, err := v.Verify(ctx, token, PrincipalHuman); err == nil || strings.Contains(err.Error(), "private-source-error") {
				t.Fatalf("fail closed: %v", err)
			}
			if _, err := v.Issue(ctx, 1, time.Minute); err == nil || strings.Contains(err.Error(), "private-source-error") {
				t.Fatalf("issuance fail closed: %v", err)
			}
		})
	}
}

func TestStagingIdentityConfiguration(t *testing.T) {
	cases := []struct {
		name   string
		change func(*StagingVerifierConfig)
	}{
		{"weak-key", func(c *StagingVerifierConfig) { c.Secret = []byte("short") }},
		{"tenant", func(c *StagingVerifierConfig) { c.TenantID = 0 }},
		{"environment", func(c *StagingVerifierConfig) { c.Environment = "" }},
		{"issuer", func(c *StagingVerifierConfig) { c.Issuer = "bad\nissuer" }},
		{"audience", func(c *StagingVerifierConfig) { c.Audience = "" }},
		{"ttl", func(c *StagingVerifierConfig) { c.MaxTTL = time.Hour }},
		{"subsecond", func(c *StagingVerifierConfig) { c.MaxTTL = time.Millisecond }},
		{"no-principals", func(c *StagingVerifierConfig) { c.Principals = nil }},
		{"unknown-role", func(c *StagingVerifierConfig) { c.Principals[1] = StagingPrincipal{PrincipalHuman, "owner"} }},
		{"unknown-kind", func(c *StagingVerifierConfig) { c.Principals[1] = StagingPrincipal{"unknown", RoleViewer} }},
		{"machine-admin", func(c *StagingVerifierConfig) { c.Principals[2] = StagingPrincipal{PrincipalService, RoleAdmin} }},
		{"subject", func(c *StagingVerifierConfig) { c.Principals[0] = StagingPrincipal{PrincipalHuman, RoleAdmin} }},
		{"resolver", func(c *StagingVerifierConfig) { c.ResolveUser = nil }},
		{"revocation", func(c *StagingVerifierConfig) { c.IsRevoked = nil }},
		{"audit", func(c *StagingVerifierConfig) { c.Audit = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newStagingFixture(t)
			tc.change(&f.cfg)
			if _, err := NewStagingVerifier(f.cfg); err == nil {
				t.Fatal("bad config accepted")
			}
		})
	}
}

func TestStagingIdentityIssueBoundsAndFrozenPolicy(t *testing.T) {
	f := newStagingFixture(t)
	v := f.verifier(t)
	for _, ttl := range []time.Duration{0, -time.Second, time.Millisecond, 2 * time.Hour} {
		if _, err := v.Issue(context.Background(), 1, ttl); err == nil {
			t.Fatalf("accepted ttl %v", ttl)
		}
	}
	if _, err := v.Issue(context.Background(), 99, time.Minute); err == nil {
		t.Fatal("unregistered user accepted")
	}
	token, _ := stagingClaims(t, v, f.cfg.Secret, 1)
	f.cfg.Secret[0] = 'X'
	f.cfg.Principals[1] = StagingPrincipal{PrincipalAgent, RoleAdmin}
	if _, err := v.Verify(context.Background(), token, PrincipalHuman); err != nil {
		t.Fatalf("caller mutated frozen policy: %v", err)
	}
	data, err := json.Marshal(f.events)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{token, "private-password-hash", "private-api-key", "private-mfa-secret", "fixture@example.test"} {
		if strings.Contains(string(data), private) {
			t.Fatal("audit leaked secret")
		}
	}
}

func TestStagingIdentityConcurrentVerification(t *testing.T) {
	f := newStagingFixture(t)
	v := f.verifier(t)
	token, _ := stagingClaims(t, v, f.cfg.Secret, 1)
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := v.Verify(context.Background(), token, PrincipalHuman); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(f.events) != 13 {
		t.Fatalf("audit count=%d", len(f.events))
	}
}

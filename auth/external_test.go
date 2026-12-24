package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func externalSign(t *testing.T, k *rsa.PrivateKey, kid string, c ExternalTokenClaims) string {
	t.Helper()
	h, _ := json.Marshal(externalHeader{Alg: "RS256", Typ: "JWT", Kid: kid})
	p, _ := json.Marshal(c)
	return externalSignBytes(t, k, h, p)
}
func externalSignBytes(t *testing.T, k *rsa.PrivateKey, h, p []byte) string {
	t.Helper()
	body := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	digest := sha256.Sum256([]byte(body))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return body + "." + base64.RawURLEncoding.EncodeToString(sig)
}
func publicJWK(k *rsa.PublicKey, kid string) PublicJWK {
	return PublicJWK{Kty: "RSA", Use: "sig", Alg: "RS256", Kid: kid, N: base64.RawURLEncoding.EncodeToString(k.N.Bytes()), E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())}
}

type externalFixture struct {
	key                                        *rsa.PrivateKey
	server                                     *httptest.Server
	cfg                                        ExternalVerifierConfig
	claims                                     ExternalTokenClaims
	mu                                         sync.Mutex
	jwks                                       PublicJWKS
	status                                     int
	cache, age                                 string
	revoked, keyRevoked, inactive, auditFailed bool
}

func newExternalFixture(t *testing.T) *externalFixture {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &externalFixture{key: k, status: 200, cache: "max-age=30", jwks: PublicJWKS{Keys: []PublicJWK{publicJWK(&k.PublicKey, "key-1")}}}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Cache-Control", f.cache)
		w.Header().Set("Age", f.age)
		w.WriteHeader(f.status)
		_ = json.NewEncoder(w).Encode(f.jwks)
	}))
	t.Cleanup(f.server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(f.server.Certificate())
	f.cfg = ExternalVerifierConfig{Issuer: f.server.URL, Audience: "core", JWKSURL: f.server.URL + "/jwks", RootCAs: roots, TenantID: 1, Environment: "staging-local", MaxTTL: time.Minute, CacheTTL: 30 * time.Second, Subjects: map[string]ExternalPrincipal{"subject-1": {UserID: 1, Kind: PrincipalHuman, Role: RoleAnalyst, RequiredGroups: []string{"operators"}}}, ResolveUser: func(context.Context, int64) (*User, error) {
		status := StatusActive
		if f.inactive {
			status = StatusDisabled
		}
		return &User{ID: 1, TenantID: 1, Role: RoleAnalyst, Status: status}, nil
	}, IsRevoked: func(context.Context, string) (bool, error) { return f.revoked, nil }, IsKeyRevoked: func(context.Context, string) (bool, error) { return f.keyRevoked, nil }, Audit: func(context.Context, StagingIdentityEvent) error {
		if f.auditFailed {
			return errors.New("synthetic audit failure")
		}
		return nil
	}}
	now := time.Now().Unix()
	f.claims = ExternalTokenClaims{Subject: "subject-1", Issuer: f.server.URL, Audience: "core", AssertionID: "assertion-1", IssuedAt: now, NotBefore: now, ExpiresAt: now + 60, TenantID: 1, Environment: "staging-local", Kind: PrincipalHuman, Role: RoleAnalyst, Groups: []string{"operators"}}
	return f
}
func TestExternalIdentityClaims(t *testing.T) {
	f := newExternalFixture(t)
	tests := []struct {
		name   string
		mutate func(*ExternalTokenClaims)
		accept bool
	}{
		{"valid", func(*ExternalTokenClaims) {}, true},
		{"audience array", func(c *ExternalTokenClaims) { c.Audience = []string{"other", "core"} }, true},
		{"wrong issuer", func(c *ExternalTokenClaims) { c.Issuer = "https://other.invalid" }, false},
		{"wrong audience", func(c *ExternalTokenClaims) { c.Audience = "other" }, false},
		{"mixed audience", func(c *ExternalTokenClaims) { c.Audience = []any{"core", 1} }, false},
		{"expired", func(c *ExternalTokenClaims) { c.IssuedAt -= 120; c.NotBefore -= 120; c.ExpiresAt -= 120 }, false},
		{"future issued", func(c *ExternalTokenClaims) { c.IssuedAt += 30 }, false},
		{"future not before", func(c *ExternalTokenClaims) { c.NotBefore += 30 }, false},
		{"missing not before", func(c *ExternalTokenClaims) { c.NotBefore = 0 }, false},
		{"long life", func(c *ExternalTokenClaims) { c.ExpiresAt += 60 }, false},
		{"wrong tenant", func(c *ExternalTokenClaims) { c.TenantID = 2 }, false},
		{"wrong environment", func(c *ExternalTokenClaims) { c.Environment = "production" }, false},
		{"unauthorized role", func(c *ExternalTokenClaims) { c.Role = RoleAdmin }, false},
		{"wrong principal kind", func(c *ExternalTokenClaims) { c.Kind = PrincipalAgent }, false},
		{"unmapped subject", func(c *ExternalTokenClaims) { c.Subject = "unknown" }, false},
		{"group missing", func(c *ExternalTokenClaims) { c.Groups = nil }, false},
		{"assertion absent", func(c *ExternalTokenClaims) { c.AssertionID = "" }, false},
	}
	v, err := NewExternalVerifier(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := f.claims
			tc.mutate(&c)
			got, err := v.Verify(context.Background(), externalSign(t, f.key, "key-1", c), PrincipalHuman)
			if (err == nil) != tc.accept {
				t.Fatalf("accept=%v error=%v", tc.accept, err)
			}
			if got != nil && (got.User.ID != 1 || got.Claims.TenantID != 1 || got.User.PasswordHash != "") {
				t.Fatal("incorrect mapped identity")
			}
		})
	}
}
func TestExternalIdentityFailClosed(t *testing.T) {
	f := newExternalFixture(t)
	tests := []struct {
		name   string
		change func(*ExternalVerifierConfig)
	}{
		{"revoked principal", func(c *ExternalVerifierConfig) {
			c.ResolveUser = func(context.Context, int64) (*User, error) {
				return &User{ID: 1, TenantID: 1, Role: RoleAnalyst, Status: StatusDisabled}, nil
			}
		}},
		{"wrong user tenant", func(c *ExternalVerifierConfig) {
			c.ResolveUser = func(context.Context, int64) (*User, error) {
				return &User{ID: 1, TenantID: 2, Role: RoleAnalyst, Status: StatusActive}, nil
			}
		}},
		{"revoked assertion", func(c *ExternalVerifierConfig) {
			c.IsRevoked = func(context.Context, string) (bool, error) { return true, nil }
		}},
		{"revocation unavailable", func(c *ExternalVerifierConfig) {
			c.IsRevoked = func(context.Context, string) (bool, error) { return false, errors.New("secret provider message") }
		}},
		{"revoked key", func(c *ExternalVerifierConfig) {
			c.IsKeyRevoked = func(context.Context, string) (bool, error) { return true, nil }
		}},
		{"key revocation unavailable", func(c *ExternalVerifierConfig) {
			c.IsKeyRevoked = func(context.Context, string) (bool, error) { return false, errors.New("secret provider message") }
		}},
		{"audit unavailable", func(c *ExternalVerifierConfig) {
			c.Audit = func(context.Context, StagingIdentityEvent) error { return errors.New("secret provider message") }
		}},
		{"untrusted tls", func(c *ExternalVerifierConfig) { c.RootCAs = x509.NewCertPool() }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := f.cfg
			tc.change(&cfg)
			v, err := NewExternalVerifier(cfg)
			if err != nil {
				t.Fatal(err)
			}
			_, err = v.Verify(context.Background(), externalSign(t, f.key, "key-1", f.claims), PrincipalHuman)
			if err == nil || strings.Contains(err.Error(), "secret provider") {
				t.Fatal("did not fail closed with safe error")
			}
		})
	}
}
func TestExternalIdentityJWKSAndTampering(t *testing.T) {
	f := newExternalFixture(t)
	v, err := NewExternalVerifier(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	token := externalSign(t, f.key, "key-1", f.claims)
	if _, err = v.Verify(ctx, token, PrincipalHuman); err != nil {
		t.Fatal(err)
	}
	t.Run("bad signature", func(t *testing.T) {
		parts := strings.Split(token, ".")
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		sig[0] ^= 1
		parts[2] = base64.RawURLEncoding.EncodeToString(sig)
		if _, err := v.Verify(ctx, strings.Join(parts, "."), PrincipalHuman); err == nil {
			t.Fatal("accepted forged signature")
		}
	})
	t.Run("tampered claims", func(t *testing.T) {
		parts := strings.Split(token, ".")
		p, _ := base64.RawURLEncoding.DecodeString(parts[1])
		parts[1] = base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(p), "analyst", "admin", 1)))
		if _, err := v.Verify(ctx, strings.Join(parts, "."), PrincipalHuman); err == nil {
			t.Fatal("accepted tampered claims")
		}
	})
	for _, h := range []string{`{"alg":"none","typ":"JWT","kid":"key-1"}`, `{"alg":"HS256","typ":"JWT","kid":"key-1"}`, `{"alg":"RS256","typ":"JWT","kid":"key-1","kid":"key-1"}`, `{"alg":"RS256","typ":"JWT","kid":"key-1","jku":"https://evil.invalid"}`} {
		t.Run("header rejection", func(t *testing.T) {
			p, _ := json.Marshal(f.claims)
			if _, err := v.Verify(ctx, externalSignBytes(t, f.key, []byte(h), p), PrincipalHuman); err == nil {
				t.Fatal("accepted unsupported header")
			}
		})
	}
	t.Run("duplicate claim", func(t *testing.T) {
		h, _ := json.Marshal(externalHeader{"RS256", "JWT", "key-1"})
		p, _ := json.Marshal(f.claims)
		p = append(p[:len(p)-1], []byte(`,"role":"analyst"}`)...)
		if _, err := v.Verify(ctx, externalSignBytes(t, f.key, h, p), PrincipalHuman); err == nil {
			t.Fatal("accepted duplicate claim")
		}
	})
	t.Run("unknown key", func(t *testing.T) {
		if _, err := v.Verify(ctx, externalSign(t, f.key, "unknown", f.claims), PrincipalHuman); err == nil {
			t.Fatal("accepted unknown key")
		}
	})
	t.Run("rotated key", func(t *testing.T) {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.jwks.Keys = append(f.jwks.Keys, publicJWK(&k.PublicKey, "key-2"))
		f.mu.Unlock()
		v.retryAfter = time.Time{}
		if _, err := v.Verify(ctx, externalSign(t, k, "key-2", f.claims), PrincipalHuman); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("stale cache unavailable", func(t *testing.T) {
		v.expires = time.Time{}
		v.retryAfter = time.Time{}
		f.mu.Lock()
		f.status = 503
		f.mu.Unlock()
		if _, err := v.Verify(ctx, token, PrincipalHuman); err == nil {
			t.Fatal("accepted stale keys during issuer outage")
		}
	})
	t.Run("stale response", func(t *testing.T) {
		v.retryAfter = time.Time{}
		f.mu.Lock()
		f.status = 200
		f.age = "31"
		f.mu.Unlock()
		if _, err := v.Verify(ctx, token, PrincipalHuman); err == nil {
			t.Fatal("accepted stale response")
		}
	})
}
func TestExternalIdentityConcurrentCache(t *testing.T) {
	f := newExternalFixture(t)
	v, err := NewExternalVerifier(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	token := externalSign(t, f.key, "key-1", f.claims)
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
}
func TestExternalIdentityConfig(t *testing.T) {
	f := newExternalFixture(t)
	for _, tc := range []struct {
		name   string
		change func(*ExternalVerifierConfig)
	}{
		{"http issuer", func(c *ExternalVerifierConfig) { c.Issuer = "http://127.0.0.1" }},
		{"http jwks", func(c *ExternalVerifierConfig) { c.JWKSURL = "http://127.0.0.1" }},
		{"userinfo", func(c *ExternalVerifierConfig) { c.JWKSURL = "https://user:secret@localhost/jwks" }},
		{"unbounded cache", func(c *ExternalVerifierConfig) { c.CacheTTL = time.Hour }},
		{"nil revocation", func(c *ExternalVerifierConfig) { c.IsKeyRevoked = nil }},
		{"empty subjects", func(c *ExternalVerifierConfig) { c.Subjects = nil }},
		{"service admin", func(c *ExternalVerifierConfig) {
			c.Subjects = map[string]ExternalPrincipal{"bad": {UserID: 1, Role: RoleAdmin, Kind: PrincipalService}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := f.cfg
			tc.change(&cfg)
			if _, err := NewExternalVerifier(cfg); err == nil {
				t.Fatal("accepted invalid policy")
			}
		})
	}
}

//go:build linux

package auth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestKeyRing(t *testing.T) (*LocalKeyRing, LocalKeyRingConfig) {
	t.Helper()
	cfg := LocalKeyRingConfig{Directory: filepath.Join(t.TempDir(), "issuer"), Lifetime: time.Hour, RotationInterval: 30 * time.Minute, Grace: time.Minute}
	r, err := OpenLocalKeyRing(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r, cfg
}
func keyClaims(now time.Time) ExternalTokenClaims {
	return ExternalTokenClaims{Subject: "principal-1", Issuer: "https://issuer.test", Audience: "core", AssertionID: "assertion-1", IssuedAt: now.Unix(), NotBefore: now.Unix(), ExpiresAt: now.Add(30 * time.Second).Unix(), TenantID: 1, Environment: "staging-local", Role: RoleAnalyst, Kind: PrincipalHuman}
}
func verifyKeyToken(t *testing.T, token string, j PublicJWK) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("invalid jwt")
	}
	k, err := parsePublicJWK(j)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig) != nil {
		t.Fatal("invalid persisted signing key")
	}
}
func TestKeyLifecycleRotation(t *testing.T) {
	r, _ := newTestKeyRing(t)
	ctx := context.Background()
	now := time.Now()
	r.now = func() time.Time { return now }
	first := r.state.Active
	token, err := r.SignJWT(ctx, keyClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := r.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	verifyKeyToken(t, token, jwks.Keys[0])
	t.Run("not yet scheduled", func(t *testing.T) {
		changed, err := r.RotateDue(ctx)
		if err != nil || changed {
			t.Fatalf("changed=%v error=%v", changed, err)
		}
	})
	t.Run("scheduled rotation", func(t *testing.T) {
		now = now.Add(30 * time.Minute)
		changed, err := r.RotateDue(ctx)
		if err != nil || !changed || r.state.Active == first {
			t.Fatalf("changed=%v error=%v", changed, err)
		}
	})
	t.Run("old key grace", func(t *testing.T) {
		revoked, err := r.IsKeyRevoked(ctx, first)
		if err != nil || revoked {
			t.Fatal("old key not available in grace")
		}
		j, _ := r.PublicJWKS()
		if len(j.Keys) != 2 {
			t.Fatal("missing overlap keys")
		}
		verifyKeyToken(t, token, j.Keys[0])
		if len(r.state.Keys[0].PrivateDER) != 0 {
			t.Fatal("retired private key retained")
		}
	})
	t.Run("expired old key", func(t *testing.T) {
		now = now.Add(time.Minute)
		revoked, err := r.IsKeyRevoked(ctx, first)
		if err != nil || !revoked {
			t.Fatal("expired old key accepted")
		}
		j, _ := r.PublicJWKS()
		if len(j.Keys) != 1 {
			t.Fatal("expired key published")
		}
	})
	second := r.state.Active
	t.Run("emergency rotation", func(t *testing.T) {
		third, err := r.Rotate(ctx, true)
		if err != nil || third == second {
			t.Fatal(err)
		}
		for _, id := range []string{first, second} {
			revoked, err := r.IsKeyRevoked(ctx, id)
			if err != nil || !revoked {
				t.Fatal("emergency did not revoke old key")
			}
		}
		j, _ := r.PublicJWKS()
		if len(j.Keys) != 1 || j.Keys[0].Kid != third {
			t.Fatal("wrong emergency publication")
		}
	})
	t.Run("unknown key", func(t *testing.T) {
		revoked, err := r.IsKeyRevoked(ctx, "unknown")
		if err != nil || !revoked {
			t.Fatal("unknown key accepted")
		}
		if r.Revoke(ctx, "unknown") == nil {
			t.Fatal("unknown revocation accepted")
		}
	})
	t.Run("revoked active key", func(t *testing.T) {
		if err := r.Revoke(ctx, r.state.Active); err != nil {
			t.Fatal(err)
		}
		if _, err := r.SignJWT(ctx, keyClaims(now)); err == nil {
			t.Fatal("revoked key signed")
		}
	})
}
func TestKeyLifecycleRestartAndPublicBackup(t *testing.T) {
	r, cfg := newTestKeyRing(t)
	ctx := context.Background()
	first := r.state.Active
	second, err := r.Rotate(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.Revoke(ctx, first); err != nil {
		t.Fatal(err)
	}
	before, err := r.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	// Public snapshot is the key-metadata backup/restore boundary. It cannot be
	// installed as a signing backend, and contains neither PKCS1 bytes nor fields.
	for _, key := range r.state.Keys {
		if len(key.PrivateDER) > 0 && strings.Contains(string(blob), base64.StdEncoding.EncodeToString(key.PrivateDER)) {
			t.Fatal("private key leaked into metadata")
		}
	}
	for _, forbidden := range []string{"private_der", "PRIVATE KEY", "\"d\":", "\"p\":", "\"q\":"} {
		if strings.Contains(string(blob), forbidden) {
			t.Fatal("private material marker in public backup")
		}
	}
	var restored KeySnapshot
	if err = json.Unmarshal(blob, &restored); err != nil || len(restored.Keys) != 2 || len(restored.History) != 3 {
		t.Fatal("metadata backup not restorable")
	}
	if _, err = OpenLocalKeyRing(cfg); err == nil {
		t.Fatal("duplicate signing owner")
	}
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenLocalKeyRing(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.state.Active != second {
		t.Fatal("active key lost on restart")
	}
	revoked, err := reopened.IsKeyRevoked(ctx, first)
	if err != nil || !revoked {
		t.Fatal("revocation lost on restart")
	}
	after, _ := reopened.Metadata()
	afterBlob, _ := json.Marshal(after)
	if string(blob) != string(afterBlob) {
		t.Fatal("public metadata changed on restart")
	}
	token, err := reopened.SignJWT(ctx, keyClaims(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	j, _ := reopened.PublicJWKS()
	verifyKeyToken(t, token, j.Keys[0])
	info, err := os.Stat(filepath.Join(cfg.Directory, "issuer-state.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("private state permissions")
	}
}
func TestKeyLifecycleRejectsUnsafeState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, LocalKeyRingConfig)
	}{
		{"broad file permissions", func(t *testing.T, c LocalKeyRingConfig) {
			t.Helper()
			if err := os.Chmod(filepath.Join(c.Directory, "issuer-state.json"), 0644); err != nil {
				t.Fatal(err)
			}
		}},
		{"missing established state", func(t *testing.T, c LocalKeyRingConfig) {
			t.Helper()
			if err := os.Remove(filepath.Join(c.Directory, "issuer-state.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{"corrupt snapshot", func(t *testing.T, c LocalKeyRingConfig) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(c.Directory, "issuer-state.json"), []byte("partial"), 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"interrupted snapshot", func(t *testing.T, c LocalKeyRingConfig) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(c.Directory, "issuer-state.next"), []byte("partial"), 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"state symlink", func(t *testing.T, c LocalKeyRingConfig) {
			t.Helper()
			p := filepath.Join(c.Directory, "issuer-state.json")
			if err := os.Rename(p, p+".saved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(p+".saved", p); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory public", func(t *testing.T, c LocalKeyRingConfig) {
			t.Helper()
			if err := os.Chmod(c.Directory, 0755); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, cfg := newTestKeyRing(t)
			r.Close()
			tc.change(t, cfg)
			if opened, err := OpenLocalKeyRing(cfg); err == nil {
				opened.Close()
				t.Fatal("unsafe state accepted")
			}
		})
	}
}
func TestKeyLifecycleExpiryAndConcurrentUse(t *testing.T) {
	r, _ := newTestKeyRing(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := r.SignJWT(ctx, keyClaims(time.Now())); err != nil {
				t.Error(err)
			}
			if _, err := r.Metadata(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	now := time.Now().Add(2 * time.Hour)
	r.now = func() time.Time { return now }
	if _, err := r.SignJWT(ctx, keyClaims(now)); err == nil {
		t.Fatal("expired key signed")
	}
	if j, _ := r.PublicJWKS(); len(j.Keys) != 0 {
		t.Fatal("expired key published")
	}
}
func TestKeyLifecycleExternalVerifierRollover(t *testing.T) {
	f := newExternalFixture(t)
	r, _ := newTestKeyRing(t)
	ctx := context.Background()
	f.cfg.IsKeyRevoked = r.IsKeyRevoked
	j, err := r.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.jwks = j
	f.mu.Unlock()
	v, err := NewExternalVerifier(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	token, err := r.SignJWT(ctx, f.claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.Verify(ctx, token, PrincipalHuman); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Rotate(ctx, true); err != nil {
		t.Fatal(err)
	}
	// The verifier still has the prior JWKS cache; durable key revocation must
	// override that cache immediately, without waiting for the refresh interval.
	if _, err = v.Verify(ctx, token, PrincipalHuman); err == nil {
		t.Fatal("cached emergency-revoked key accepted")
	}
	j, err = r.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.jwks = j
	f.mu.Unlock()
	v.retryAfter = time.Time{}
	token, err = r.SignJWT(ctx, f.claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.Verify(ctx, token, PrincipalHuman); err != nil {
		t.Fatal(err)
	}
}

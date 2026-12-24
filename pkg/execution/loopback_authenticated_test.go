package execution

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/vault"
)

const testConnectorToken = "synthetic-local-token-never-production"

func authenticatedFixture(t *testing.T, handler http.HandlerFunc) (*LoopbackHTTPBackend, *AuthenticatedLoopbackConfig, *ConnectorCredential, *loopbackRecorder) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	credential := &ConnectorCredential{Reference: "fixture-ref", Endpoint: server.URL + "/config", TenantID: 1, Environment: "production-test", Credential: vault.Credential{Password: testConnectorToken, ExpiresAt: time.Now().Add(time.Hour)}}
	cfg := &AuthenticatedLoopbackConfig{Endpoint: credential.Endpoint, Roots: roots, TenantID: 1, Environment: credential.Environment, CredentialRef: credential.Reference, ResolveCredential: func(context.Context, string) (ConnectorCredential, error) { return *credential, nil }, Authorize: func(context.Context, int64, string, string, string) error { return nil }}
	recorder := &loopbackRecorder{}
	b, err := NewAuthenticatedLoopbackHTTPBackend(*cfg, recorder, allowConnectorGuard)
	if err != nil {
		t.Fatal(err)
	}
	return b, cfg, credential, recorder
}

func allowConnectorGuard(_ context.Context, _ int64, _ string, raw []byte) ([]byte, error) {
	return raw, nil
}

func TestAuthenticatedLoopbackRotationRevocationAndManager(t *testing.T) {
	var gets, puts atomic.Int64
	var expected atomic.Value
	expected.Store(testConnectorToken)
	b, cfg, credential, recorder := authenticatedFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+expected.Load().(string) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPut {
			puts.Add(1)
		} else {
			gets.Add(1)
		}
		_, _ = w.Write([]byte(`{"secure":true}`))
	})
	ctx := context.Background()
	if _, err := b.Observe(ctx, 1, "collect"); err != nil {
		t.Fatal(err)
	}
	credential.Credential.Password = "rotated-fixture-token"
	expected.Store(credential.Credential.Password)
	if _, err := b.Observe(ctx, 1, "collect"); err != nil {
		t.Fatal("rotation", err)
	}
	p, task := loopbackTask(t, b)
	guardian, err := NewGuardian(p)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(guardian, recorder, b)
	if err != nil {
		t.Fatal(err)
	}
	result, err := manager.Run(ctx, task)
	if err != nil || result.Status != "awaiting_review" {
		t.Fatalf("manager: %+v %v", result, err)
	}
	credential.Revoked = true
	if _, err = b.Observe(ctx, 1, "collect"); !errors.Is(err, ErrConnectorCredential) {
		t.Fatalf("revocation: %v", err)
	}
	if puts.Load() != 1 || gets.Load() != 3 {
		t.Fatalf("gets %d puts %d", gets.Load(), puts.Load())
	}
	encoded, err := json.Marshal(recorder.events)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(testConnectorToken)) || bytes.Contains(encoded, []byte(credential.Credential.Password)) {
		t.Fatal("secret in audit")
	}
	encoded, err = json.Marshal(credential)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(credential.Credential.Password)) {
		t.Fatal("secret serialized")
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v", credential, credential, credential), credential.Credential.Password) {
		t.Fatal("secret in diagnostic formatting")
	}
	if _, err = NewLoopbackHTTPBackend(cfg.Endpoint, recorder); err == nil {
		t.Fatal("legacy constructor accepted https")
	}
}

func TestAuthenticatedLoopbackCredentialAndPolicyDenialsBeforeNetwork(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*AuthenticatedLoopbackConfig, *ConnectorCredential)
		guard  func(context.Context, int64, string, []byte) ([]byte, error)
		tenant int64
	}{
		{name: "revoked", change: func(_ *AuthenticatedLoopbackConfig, c *ConnectorCredential) { c.Revoked = true }},
		{name: "expired", change: func(_ *AuthenticatedLoopbackConfig, c *ConnectorCredential) {
			c.Credential.ExpiresAt = time.Now().Add(-time.Second)
		}},
		{name: "missing-expiry", change: func(_ *AuthenticatedLoopbackConfig, c *ConnectorCredential) { c.Credential.ExpiresAt = time.Time{} }},
		{name: "wrong-reference", change: func(_ *AuthenticatedLoopbackConfig, c *ConnectorCredential) { c.Reference = "other" }},
		{name: "wrong-endpoint", change: func(_ *AuthenticatedLoopbackConfig, c *ConnectorCredential) { c.Endpoint += "?other" }},
		{name: "wrong-credential-tenant", change: func(_ *AuthenticatedLoopbackConfig, c *ConnectorCredential) { c.TenantID = 2 }},
		{name: "wrong-environment", change: func(_ *AuthenticatedLoopbackConfig, c *ConnectorCredential) { c.Environment = "other" }},
		{name: "wrong-request-tenant", tenant: 2},
		{name: "header-injection", change: func(_ *AuthenticatedLoopbackConfig, c *ConnectorCredential) {
			c.Credential.Password = "token\r\nX: secret"
		}},
		{name: "lookup-error", change: func(c *AuthenticatedLoopbackConfig, _ *ConnectorCredential) {
			c.ResolveCredential = func(context.Context, string) (ConnectorCredential, error) {
				return ConnectorCredential{}, errors.New(testConnectorToken)
			}
		}},
		{name: "authority", change: func(c *AuthenticatedLoopbackConfig, _ *ConnectorCredential) {
			c.Authorize = func(context.Context, int64, string, string, string) error { return errors.New(testConnectorToken) }
		}},
		{name: "privacy", guard: func(context.Context, int64, string, []byte) ([]byte, error) { return nil, ErrDenied }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int64
			_, cfg, credential, recorder := authenticatedFixture(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); _, _ = w.Write([]byte(`{"secure":true}`)) })
			if tc.change != nil {
				tc.change(cfg, credential)
			}
			guard := tc.guard
			if guard == nil {
				guard = allowConnectorGuard
			}
			b, err := NewAuthenticatedLoopbackHTTPBackend(*cfg, recorder, guard)
			if err != nil {
				t.Fatal(err)
			}
			tenant := tc.tenant
			if tenant == 0 {
				tenant = 1
			}
			if _, err = b.Observe(context.Background(), tenant, "collect"); err == nil || strings.Contains(err.Error(), testConnectorToken) {
				t.Fatalf("failure not sanitized: %v", err)
			}
			if calls.Load() != 0 {
				t.Fatal("policy denial reached network")
			}
		})
	}
}

func TestAuthenticatedLoopbackFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"invalid-auth", 401, "", ErrConnectorAuthentication},
		{"forbidden", 403, "", ErrConnectorAuthentication},
		{"rate-limit", 429, "", ErrConnectorRateLimited},
		{"server-error", 503, "", ErrConnectorStatus},
		{"malformed", 200, "not json", ErrConnectorMalformedResponse},
		{"oversize", 200, strings.Repeat("x", 4097), ErrConnectorMalformedResponse},
		{"partial", 200, `{"secure":`, ErrConnectorPartialResponse},
		{"timeout", 0, "", context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int64
			b, _, _, _ := authenticatedFixture(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if tc.name == "timeout" {
					<-r.Context().Done()
					return
				}
				if tc.name == "partial" {
					w.Header().Set("Content-Length", "100")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			defer cancel()
			if raw, err := b.Observe(ctx, 1, "collect"); !errors.Is(err, tc.want) || raw != nil {
				t.Fatalf("got %q %v; want %v", raw, err, tc.want)
			}
			if requests.Load() != 1 {
				t.Fatalf("unexpected retry %d", requests.Load())
			}
		})
	}
}

func TestAuthenticatedLoopbackTLSAndConstruction(t *testing.T) {
	_, cfg, _, recorder := authenticatedFixture(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"secure":true}`)) })
	for _, endpoint := range []string{"http://127.0.0.1:1234/config", "https://localhost:1234/config", "https://127.0.0.2:1234/config", "https://example.com:1234/config", cfg.Endpoint + "?x=1", cfg.Endpoint + "/other"} {
		c := *cfg
		c.Endpoint = endpoint
		if _, err := NewAuthenticatedLoopbackHTTPBackend(c, recorder, allowConnectorGuard); err == nil {
			t.Fatalf("accepted %s", endpoint)
		}
	}
	for _, change := range []func(*AuthenticatedLoopbackConfig){func(c *AuthenticatedLoopbackConfig) { c.Roots = nil }, func(c *AuthenticatedLoopbackConfig) { c.Authorize = nil }, func(c *AuthenticatedLoopbackConfig) { c.ResolveCredential = nil }, func(c *AuthenticatedLoopbackConfig) { c.Environment = "" }, func(c *AuthenticatedLoopbackConfig) { c.CredentialRef = "" }} {
		c := *cfg
		change(&c)
		if _, err := NewAuthenticatedLoopbackHTTPBackend(c, recorder, allowConnectorGuard); err == nil {
			t.Fatal("incomplete trust configuration accepted")
		}
	}
	if _, err := NewAuthenticatedLoopbackHTTPBackend(*cfg, recorder, nil); err == nil {
		t.Fatal("privacy gate optional")
	}
	c := *cfg
	c.Roots = x509.NewCertPool()
	b, err := NewAuthenticatedLoopbackHTTPBackend(c, recorder, allowConnectorGuard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Observe(context.Background(), 1, "collect"); !errors.Is(err, ErrConnectorTLS) {
		t.Fatalf("untrusted ca: %v", err)
	}
}

func TestAuthenticatedLoopbackTLSHostnameFailure(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wrong.example"}, DNSNames: []string{"wrong.example"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	c := AuthenticatedLoopbackConfig{Endpoint: server.URL + "/config", Roots: roots, TenantID: 1, Environment: "test", CredentialRef: "fixture", Authorize: func(context.Context, int64, string, string, string) error { return nil }}
	c.ResolveCredential = func(context.Context, string) (ConnectorCredential, error) {
		return ConnectorCredential{Reference: c.CredentialRef, Endpoint: c.Endpoint, TenantID: 1, Environment: c.Environment, Credential: vault.Credential{Password: testConnectorToken, ExpiresAt: time.Now().Add(time.Hour)}}, nil
	}
	b, err := NewAuthenticatedLoopbackHTTPBackend(c, &loopbackRecorder{}, allowConnectorGuard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Observe(context.Background(), 1, "collect"); !errors.Is(err, ErrConnectorTLS) {
		t.Fatalf("hostname: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("hostname failure reached handler")
	}
}

func TestAuthenticatedLoopbackAuthorityTaskAndRedirect(t *testing.T) {
	var escaped atomic.Int64
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { escaped.Add(1) }))
	defer destination.Close()
	b, _, _, recorder := authenticatedFixture(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL+"/config", http.StatusTemporaryRedirect)
	})
	p, task := loopbackTask(t, b)
	g, err := NewGuardian(p)
	if err != nil {
		t.Fatal(err)
	}
	task.Capabilities.Network.Allow = []string{destination.URL + "/config"}
	manager, err := NewManager(g, recorder, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = manager.Run(context.Background(), task); err == nil {
		t.Fatal("outside-scope task admitted")
	}
	if _, err = b.Observe(context.Background(), 1, "collect"); err == nil {
		t.Fatal("redirect followed")
	}
	if escaped.Load() != 0 {
		t.Fatal("redirect leaked credential to second endpoint")
	}
}

func TestAuthenticatedLoopbackRevokedBetweenPutAndReadback(t *testing.T) {
	var revoked atomic.Bool
	var requests atomic.Int64
	_, cfg, credential, recorder := authenticatedFixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method == http.MethodPut {
			revoked.Store(true)
		}
		_, _ = w.Write([]byte(`{"secure":true}`))
	})
	cfg.ResolveCredential = func(context.Context, string) (ConnectorCredential, error) {
		copy := *credential
		copy.Revoked = revoked.Load()
		return copy, nil
	}
	b, err := NewAuthenticatedLoopbackHTTPBackend(*cfg, recorder, allowConnectorGuard)
	if err != nil {
		t.Fatal(err)
	}
	p, task := loopbackTask(t, b)
	g, err := NewGuardian(p)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(g, recorder, b)
	if err != nil {
		t.Fatal(err)
	}
	result, err := manager.Run(context.Background(), task)
	if err == nil || result.Status == "awaiting_review" || requests.Load() != 1 {
		t.Fatalf("revoked readback reached network or claimed success: %+v %v requests=%d", result, err, requests.Load())
	}
}

func TestAuthenticatedLoopbackResponsePrivacyDenied(t *testing.T) {
	_, cfg, _, recorder := authenticatedFixture(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"secure":true}`)) })
	b, err := NewAuthenticatedLoopbackHTTPBackend(*cfg, recorder, func(_ context.Context, _ int64, method string, raw []byte) ([]byte, error) {
		if method == "response" {
			return nil, ErrDenied
		}
		return raw, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Observe(context.Background(), 1, "collect")
	if raw != nil || !errors.Is(err, ErrDenied) {
		t.Fatalf("denied response released: %q %v", raw, err)
	}
}

func TestAuthenticatedLoopbackReflectedCredentialExcluded(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			var requests atomic.Int64
			b, _, _, recorder := authenticatedFixture(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				_, _ = w.Write([]byte(`{"secure":true,"note":"` + testConnectorToken + `"}`))
			})
			var payload []byte
			if method == http.MethodPut {
				payload = []byte(`{"secure":true,"note":"` + testConnectorToken + `"}`)
			}
			raw, err := b.request(context.Background(), 1, "collect", method, payload)
			if raw != nil || !errors.Is(err, ErrDenied) {
				t.Fatalf("credential body released: %q %v", raw, err)
			}
			if method == http.MethodPut && requests.Load() != 0 {
				t.Fatal("credential in request body transmitted")
			}
			events, err := json.Marshal(recorder.events)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(events, []byte(testConnectorToken)) {
				t.Fatal("credential in audit")
			}
		})
	}
}

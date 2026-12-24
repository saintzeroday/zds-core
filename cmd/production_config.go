package cmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/auth"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/vault"
	_ "github.com/saintzeroday/zds-core/vault/cyberark"
	_ "github.com/saintzeroday/zds-core/vault/hashicorp"
)

// This local qualification configuration extends the existing staging profile.
// It deliberately cannot enable a public listener or an enterprise environment.
type hardeningConfig struct {
	Version                  string                            `json:"version"`
	AdminListen              string                            `json:"admin_listen"`
	HealthListen             string                            `json:"health_listen"`
	Ingress                  []string                          `json:"ingress"`
	Issuer                   string                            `json:"issuer"`
	Audience                 string                            `json:"audience"`
	JWKSURL                  string                            `json:"jwks_url"`
	Subjects                 map[string]auth.ExternalPrincipal `json:"subjects"`
	CredentialRef            string                            `json:"credential_ref"`
	RequireClientCertificate bool                              `json:"require_client_certificate"`
}

func (h *hardeningConfig) validate(c stagingConfig) error {
	if h.Version != "hardening-local-v1" || !stagingAddress(h.AdminListen) || !stagingAddress(h.HealthListen) || h.AdminListen == h.HealthListen || h.AdminListen == c.Listen || h.HealthListen == c.Listen || h.AdminListen == c.Target || h.HealthListen == c.Target || len(h.Ingress) != 1 || h.Ingress[0] != "127.0.0.1" || !stagingSafeName(h.CredentialRef) || len(h.Subjects) != 4 {
		return stagingDenied()
	}
	for _, endpoint := range []string{h.Issuer, h.JWKSURL} {
		u, e := url.Parse(endpoint)
		if e != nil || u.Scheme != "https" || !stagingAddress(u.Host) || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return stagingDenied()
		}
	}
	seen := map[int64]bool{}
	for _, p := range h.Subjects {
		want, ok := stagingUsers[p.UserID]
		if !ok || p.Kind != want.Kind || p.Role != want.Role || seen[p.UserID] {
			return stagingDenied()
		}
		seen[p.UserID] = true
	}
	return nil
}
func (s *stagingRuntime) targetEndpoint() string {
	scheme := "http"
	if s.cfg.Hardening != nil {
		scheme = "https"
	}
	return scheme + "://" + s.cfg.Target + "/config"
}

func (s *stagingRuntime) trustRoots() (*x509.CertPool, error) {
	raw, e := stagingPrivate(filepath.Join(s.root, "trust-ca.pem"), 65536)
	if e != nil {
		return nil, stagingDenied()
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(raw) {
		return nil, stagingDenied()
	}
	return p, nil
}
func (s *stagingRuntime) serverTLS() (*tls.Config, error) {
	cert, e := stagingPrivate(filepath.Join(s.root, "server-cert.pem"), 65536)
	if e != nil {
		return nil, stagingDenied()
	}
	key, e := stagingPrivate(filepath.Join(s.root, "server-key.pem"), 65536)
	if e != nil {
		return nil, stagingDenied()
	}
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil {
		return nil, stagingDenied()
	}
	c := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	if s.cfg.Hardening.RequireClientCertificate {
		c.ClientCAs, e = s.trustRoots()
		if e != nil {
			return nil, e
		}
		c.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return c, nil
}

func (s *stagingRuntime) makeExternalIdentity() error {
	h := s.cfg.Hardening
	roots, e := s.trustRoots()
	if e != nil {
		return e
	}
	v, e := auth.NewExternalVerifier(auth.ExternalVerifierConfig{Issuer: h.Issuer, Audience: h.Audience, JWKSURL: h.JWKSURL, RootCAs: roots, TenantID: 1, Environment: s.cfg.Environment, MaxTTL: 15 * time.Minute, CacheTTL: 30 * time.Second, Subjects: h.Subjects,
		ResolveUser: func(ctx context.Context, id int64) (*auth.User, error) {
			st, e := loadStagingState(s.root)
			p, ok := stagingUsers[id]
			if e != nil || !ok {
				return nil, stagingDenied()
			}
			status := auth.StatusActive
			if st.DisabledPrincipals[strconv.FormatInt(id, 10)] {
				status = auth.StatusDisabled
			}
			return &auth.User{ID: id, TenantID: 1, Role: p.Role, Status: status}, nil
		},
		IsRevoked: func(ctx context.Context, id string) (bool, error) {
			st, e := loadStagingState(s.root)
			return st.Revoked[id], e
		},
		IsKeyRevoked: func(ctx context.Context, id string) (bool, error) {
			st, e := loadStagingState(s.root)
			return st.Revoked["key-"+id], e
		},
		Audit: func(ctx context.Context, v auth.StagingIdentityEvent) error {
			return s.audit(ctx, "staging.identity", v)
		},
	})
	if e != nil {
		return e
	}
	s.identity = v
	return nil
}

type localConnectorCredential struct {
	Reference   string    `json:"reference"`
	Endpoint    string    `json:"endpoint"`
	TenantID    int64     `json:"tenant_id"`
	Environment string    `json:"environment"`
	ExpiresAt   time.Time `json:"expires_at"`
	Revoked     bool      `json:"revoked"`
	Token       string    `json:"token"`
}

func (s *stagingRuntime) resolveConnectorCredential(ctx context.Context, ref string) (execution.ConnectorCredential, error) {
	var c localConnectorCredential
	if ctx.Err() != nil || ref != s.cfg.Hardening.CredentialRef {
		return execution.ConnectorCredential{}, stagingDenied()
	}
	raw, e := stagingPrivate(filepath.Join(s.root, "connector-credential.json"), 8192)
	if e != nil || stagingStrict(raw, &c) != nil {
		return execution.ConnectorCredential{}, stagingDenied()
	}
	return execution.ConnectorCredential{Reference: c.Reference, Endpoint: c.Endpoint, TenantID: c.TenantID, Environment: c.Environment, Revoked: c.Revoked, Credential: vault.Credential{Password: c.Token, ExpiresAt: c.ExpiresAt}}, nil
}

func (s *stagingRuntime) networkHandler(surface string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, e := net.SplitHostPort(r.RemoteAddr)
		if e != nil || host != "127.0.0.1" {
			stageError(w, 403)
			return
		}
		// Forwarded headers never establish authority or replace peer identity.
		for name := range r.Header {
			if strings.EqualFold(name, "Forwarded") || strings.HasPrefix(strings.ToLower(name), "x-forwarded-") {
				stageError(w, 400)
				return
			}
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		path := r.URL.Path
		isHealth := path == "/livez" || path == "/readyz"
		isAdmin := path == "/api/v1/staging/approve" || path == "/api/v1/staging/control" || path == "/api/v1/staging/status" || strings.HasPrefix(path, "/api/v1/workflows/")
		if surface == "health" && !isHealth || surface == "admin" && (isHealth || !isAdmin) || surface == "api" && (isHealth || isAdmin) {
			http.NotFound(w, r)
			return
		}
		http.MaxBytesHandler(s.server, 1<<20).ServeHTTP(w, r)
	})
}

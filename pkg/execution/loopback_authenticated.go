package execution

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/vault"
)

var (
	ErrConnectorCredential        = errors.New("connector credential denied")
	ErrConnectorAuthentication    = errors.New("connector authentication rejected")
	ErrConnectorTLS               = errors.New("connector tls verification failed")
	ErrConnectorTransport         = errors.New("connector transport failed")
	ErrConnectorRateLimited       = errors.New("connector rate limited")
	ErrConnectorStatus            = errors.New("connector response status rejected")
	ErrConnectorPartialResponse   = errors.New("connector partial response")
	ErrConnectorMalformedResponse = errors.New("connector malformed response")
)

// ConnectorCredential is a scoped result from the existing vault credential
// abstraction. Secret material is transient and excluded from JSON. Resolvers
// must consult current revocation state on each call and honor context cancellation.
type ConnectorCredential struct {
	Reference   string           `json:"reference"`
	Endpoint    string           `json:"endpoint"`
	TenantID    int64            `json:"tenant_id"`
	Environment string           `json:"environment"`
	Revoked     bool             `json:"revoked"`
	Credential  vault.Credential `json:"-"`
}

// AuthenticatedLoopbackConfig is trusted application configuration, never model
// output. It contains a reference only; the resolver owns credential acquisition.
// Authorize must bind the caller to the fixed tenant/environment for every GET
// and PUT. It is distinct from the mandatory privacy/egress guard.
type AuthenticatedLoopbackConfig struct {
	Endpoint          string
	Roots             *x509.CertPool
	TenantID          int64
	Environment       string
	CredentialRef     string
	ResolveCredential func(context.Context, string) (ConnectorCredential, error)
	Authorize         func(context.Context, int64, string, string, string) error
}

func NewAuthenticatedLoopbackHTTPBackend(c AuthenticatedLoopbackConfig, recorder Recorder, guard func(context.Context, int64, string, []byte) ([]byte, error)) (*LoopbackHTTPBackend, error) {
	u, err := url.Parse(c.Endpoint)
	if err != nil || !validLoopbackEndpoint(c.Endpoint) || u.Scheme != "https" || c.Roots == nil || c.TenantID < 1 || !validID(c.Environment) || !validID(c.CredentialRef) || c.ResolveCredential == nil || c.Authorize == nil || recorder == nil || guard == nil {
		return nil, ErrDenied
	}
	// Clone caller-owned roots: later mutation cannot expand the trusted CA set.
	c.Roots = c.Roots.Clone()
	b, err := newLoopbackHTTPBackend(c.Endpoint, recorder, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.Roots})
	if err != nil {
		return nil, err
	}
	b.auth = &c
	b.guard = guard
	return b, nil
}

func validConnectorCredential(v ConnectorCredential, c AuthenticatedLoopbackConfig, now time.Time) bool {
	if v.Reference != c.CredentialRef || v.Endpoint != c.Endpoint || v.TenantID != c.TenantID || v.Environment != c.Environment || v.Revoked || v.Credential.ExpiresAt.IsZero() || !now.Before(v.Credential.ExpiresAt) {
		return false
	}
	token := v.Credential.Password
	// RFC 6750 bearer token grammar, bounded and never copied to evidence.
	if len(token) < 1 || len(token) > 4096 {
		return false
	}
	padding := false
	for _, ch := range token {
		if ch == '=' {
			padding = true
			continue
		}
		if padding || !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || strings.ContainsRune("-._~+/", ch)) {
			return false
		}
	}
	return token[0] != '='
}

// AuthenticatedScope exposes only trusted non-secret provenance to the collector.
func (b *LoopbackHTTPBackend) AuthenticatedScope() (tenant int64, environment string, authenticated bool) {
	if b == nil || b.auth == nil {
		return 0, "", false
	}
	return b.auth.TenantID, b.auth.Environment, true
}

func connectorFailureCategory(err error) string {
	switch {
	case errors.Is(err, ErrDenied):
		return "policy_denied"
	case errors.Is(err, ErrConnectorCredential):
		return "credential_denied"
	case errors.Is(err, ErrConnectorAuthentication):
		return "authentication_rejected"
	case errors.Is(err, ErrConnectorTLS):
		return "tls_verification"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, ErrConnectorRateLimited):
		return "rate_limited"
	case errors.Is(err, ErrConnectorPartialResponse):
		return "partial_response"
	case errors.Is(err, ErrConnectorMalformedResponse):
		return "malformed_response"
	case errors.Is(err, ErrConnectorStatus):
		return "response_status"
	default:
		return "request_failed"
	}
}

// String and GoString prevent incidental structured diagnostics from rendering
// the embedded vault secret. JSON omits Credential independently.
func (ConnectorCredential) String() string   { return "connector credential [redacted]" }
func (ConnectorCredential) GoString() string { return "connector credential [redacted]" }

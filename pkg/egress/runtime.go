package egress

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

// RuntimeGate is the shared acquisition/egress boundary for the staged host.
// Trusted construction pins scope; arbitrary callers cannot supply policy callbacks.
// It is not a sandbox against malicious same-process code or the OS account owner.
type RuntimePolicy struct {
	TenantID     int64
	Environment  string
	Destinations []string
	TokenizePII  bool
	Audit        func(context.Context, RuntimeDecision) error
	Authorize    func(context.Context, string) error
}
type RuntimeDecision struct {
	Policy      string `json:"policy"`
	TenantID    int64  `json:"tenant_id"`
	Environment string `json:"environment"`
	Destination string `json:"destination"`
	Action      string `json:"action"`
	SHA256      string `json:"sha256,omitempty"`
}
type RuntimeGate struct {
	policy  RuntimePolicy
	allowed map[string]bool
	mu      sync.Mutex
	tokens  map[string]string
}

var emailPII = regexp.MustCompile(`[A-Za-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
var explicitSecret = regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|authorization|access[_-]?token)\s*[=:]\s*[^\s,;}<]+|-----BEGIN [A-Z ]*PRIVATE KEY-----`)

func NewRuntimeGate(p RuntimePolicy) (*RuntimeGate, error) {
	if p.TenantID <= 0 || p.Environment != "staging-local" || p.Audit == nil || p.Authorize == nil || len(p.Destinations) == 0 {
		return nil, ErrDenied
	}
	g := &RuntimeGate{policy: p, allowed: map[string]bool{}, tokens: map[string]string{}}
	for _, d := range p.Destinations {
		if d == "" || len(d) > 128 || g.allowed[d] {
			return nil, ErrDenied
		}
		g.allowed[d] = true
	}
	g.policy.Destinations = nil
	return g, nil
}

// Prepare screens before authorization and before callers may retain input.
// Confidential/customer free-form formats are denied: this gate does not infer
// all PII or downgrade unknown sensitive records. Public/internal email PII is
// redacted (or tokenized in a bounded process-local map); recognized secrets deny.
func (g *RuntimeGate) Prepare(ctx context.Context, tenant int64, environment, destination string, class modelrouter.Classification, payload []byte) ([]byte, error) {
	if g == nil {
		return nil, ErrDenied
	}
	d := RuntimeDecision{Policy: "staging-runtime-v1", TenantID: g.policy.TenantID, Environment: g.policy.Environment, Action: "deny"}
	deny := func() ([]byte, error) {
		d.Action = "deny"
		d.SHA256 = ""
		_ = g.policy.Audit(ctx, d)
		return nil, ErrDenied
	}
	if ctx.Err() != nil || tenant != g.policy.TenantID || environment != g.policy.Environment || !g.allowed[destination] {
		return deny()
	}
	d.Destination = destination
	if len(payload) > 1<<20 || !utf8.Valid(payload) || (class != modelrouter.ClassificationPublic && class != modelrouter.ClassificationInternal) || modelrouter.ValidateClassification(ctx) != nil {
		return deny()
	}
	if existing, ok := modelrouter.ClassificationFromContext(ctx); ok && existing != class {
		return deny()
	}
	if bytes.Contains(payload, []byte(`\u`)) || bytes.Contains(payload, []byte("&#")) {
		return deny()
	}
	if _, secret := RedactText(string(payload)); secret || explicitSecret.MatchString(strings.NewReplacer(`\`, "", `"`, "", "'", "").Replace(string(payload))) {
		return deny()
	}
	result := bytes.Clone(payload)
	d.Action = "allow"
	if emailPII.Match(result) {
		d.Action = "redact"
		if g.policy.TokenizePII {
			g.mu.Lock()
			defer g.mu.Unlock()
			d.Action = "tokenize"
			failed := false
			result = emailPII.ReplaceAllFunc(result, func(raw []byte) []byte {
				if len(g.tokens) >= 256 {
					failed = true
					return nil
				}
				b := make([]byte, 16)
				if _, err := rand.Read(b); err != nil {
					failed = true
					return nil
				}
				token := "pii-" + hex.EncodeToString(b)
				g.tokens[token] = string(raw)
				return []byte(token)
			})
			if failed {
				return deny()
			}
		} else {
			result = emailPII.ReplaceAll(result, []byte("redacted-pii"))
		}
	}
	sum := sha256.Sum256(result)
	d.SHA256 = hex.EncodeToString(sum[:])
	if g.policy.Audit(ctx, d) != nil {
		return nil, ErrDenied
	}
	if g.policy.Authorize(ctx, destination) != nil {
		return nil, ErrDenied
	}
	return result, nil
}

// Restore is a trusted-host capability, not an exposed network operation.
// The map never leaves process memory; restart intentionally loses restoration.
func (g *RuntimeGate) Restore(ctx context.Context, token string) (string, error) {
	if g == nil || ctx.Err() != nil || g.policy.Authorize(ctx, "restore") != nil {
		return "", ErrDenied
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	value, ok := g.tokens[token]
	if !ok {
		return "", ErrDenied
	}
	if g.policy.Audit(ctx, RuntimeDecision{Policy: "staging-runtime-v1", TenantID: g.policy.TenantID, Environment: g.policy.Environment, Action: "restore"}) != nil {
		return "", ErrDenied
	}
	return value, nil
}

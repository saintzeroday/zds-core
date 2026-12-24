package modelrouter

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"regexp"
	"time"
)

const XAIResponsesEndpoint = "https://api.x.ai/v1/responses"
const xaiParserRevision = "xai-responses-research-v1-2026-09-16"
const xaiResponseLimit = 8 << 20

var (
	ErrXAIDisabled      = errors.New("xai research provider disabled")
	ErrXAICredentials   = errors.New("xai research credentials unavailable")
	ErrXAIRateLimited   = errors.New("xai research rate limited; no retry attempted")
	ErrXAITransport     = errors.New("xai research transport failed; billing unknown")
	ErrXAIHTTP          = errors.New("xai research http request rejected; billing unknown")
	ErrXAIResponseLimit = errors.New("xai research response exceeds byte budget")
)

// XAIConfig is explicit operator configuration. No defaults register xAI or
// enable it for a worker. APIKeyEnv is a reference, never the credential itself.
// The v1 contract supports only the currently documented grok-4.6 model.
type XAIConfig struct {
	Enabled     bool          `json:"enabled"`
	Model       string        `json:"model"`
	Endpoint    string        `json:"endpoint"`
	APIKeyEnv   string        `json:"api_key_env"`
	SearchTools []string      `json:"search_tools"`
	Timeout     time.Duration `json:"timeout"`
}

type XAIProvider struct {
	enabled    bool
	model      string
	keyEnv     string
	tools      []string
	timeout    time.Duration
	transport  http.RoundTripper
	credential func(string) string
	now        func() time.Time
	origin     string
}

var _ Provider = (*XAIProvider)(nil)
var xaiEnvironmentName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// NewXAIProvider does no I/O and reads no environment values. Omitted/disabled
// configuration is inert. Production transport authority cannot be overridden.
func NewXAIProvider(cfg XAIConfig) (*XAIProvider, error) {
	p := &XAIProvider{enabled: cfg.Enabled, model: cfg.Model}
	if !cfg.Enabled {
		return p, nil
	}
	if cfg.Model != "grok-4.6" || cfg.Endpoint != XAIResponsesEndpoint || !xaiEnvironmentName.MatchString(cfg.APIKeyEnv) || len(cfg.SearchTools) < 1 || len(cfg.SearchTools) > 2 || cfg.Timeout < 0 || cfg.Timeout > 60*time.Second {
		return nil, ErrResearchPolicy
	}
	seen := map[string]bool{}
	for _, tool := range cfg.SearchTools {
		if (tool != "web_search" && tool != "x_search") || seen[tool] {
			return nil, ErrResearchPolicy
		}
		seen[tool] = true
	}
	p.keyEnv, p.tools, p.timeout = cfg.APIKeyEnv, append([]string(nil), cfg.SearchTools...), cfg.Timeout
	if p.timeout == 0 {
		p.timeout = 30 * time.Second
	}
	p.credential, p.now, p.origin = os.Getenv, time.Now, "provider_response"
	p.transport = &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second, MaxResponseHeaderBytes: 32 << 10, DisableKeepAlives: true, DisableCompression: true}
	return p, nil
}
func (p *XAIProvider) Name() string { return "xai" }
func (p *XAIProvider) Models() []string {
	if p.model == "" {
		return nil
	}
	return []string{p.model}
}

func (p *XAIProvider) preflight(ctx context.Context, messages []Message, opts CompletionOptions) error {
	if p == nil || !p.enabled {
		return ErrXAIDisabled
	}
	scope, ok := ctx.Value(researchScopeKey{}).(researchScope)
	if !ok || scope.provider != p || scope.recorder == nil || opts.Model != p.model {
		return ErrResearchPolicy
	}
	return validateResearchScope(ctx, messages, opts)
}

func (p *XAIProvider) Complete(ctx context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	if err := p.preflight(ctx, messages, opts); err != nil {
		return nil, err
	}
	body, err := xaiRequest(messages, opts, p.tools)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := p.credential(p.keyEnv)
	if key == "" || len(key) > 4096 {
		return nil, ErrXAICredentials
	}
	for _, c := range key {
		if c <= 32 || c >= 127 {
			return nil, ErrXAICredentials
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, XAIResponsesEndpoint, bytes.NewReader(body))
	if err != nil {
		return nil, ErrResearchPolicy
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Transport: p.transport, Timeout: p.timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil {
		return nil, xaiTransportError(ctx, err)
	}
	defer response.Body.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusTooManyRequests {
		return nil, ErrXAIRateLimited
	}
	if response.StatusCode != http.StatusOK {
		return nil, ErrXAIHTTP
	}
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || response.Header.Get("Content-Encoding") != "" {
		return nil, ErrResearchMalformed
	}
	if response.ContentLength > xaiResponseLimit {
		return nil, ErrXAIResponseLimit
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, xaiResponseLimit+1))
	if err != nil {
		return nil, xaiTransportError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(data) > xaiResponseLimit {
		return nil, ErrXAIResponseLimit
	}
	return normalizeXAIResponse(data, p.tools, p.origin, p.now().UTC())
}
func xaiTransportError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var n net.Error
	if errors.As(err, &n) && n.Timeout() {
		return context.DeadlineExceeded
	}
	return ErrXAITransport
}

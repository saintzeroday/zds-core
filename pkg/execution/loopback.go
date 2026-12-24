package execution

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/pkg/egress"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

const LoopbackHTTPBackendName = "local-loopback-http"
const loopbackPut = "http-put-config"
const loopbackRead = "http-readback-config"

// LoopbackHTTPBackend is a fixed HTTP config capability, never a shell or generic
// URL fetcher. The trusted host owns this backend and its exact endpoint.
type LoopbackHTTPBackend struct {
	mu              sync.Mutex
	endpoint, image string
	recorder        Recorder
	guard           func(context.Context, int64, string, []byte) ([]byte, error)
	client          *http.Client
	auth            *AuthenticatedLoopbackConfig
	next            uint64
	envs            map[string]*loopbackEnvironment
}
type loopbackEnvironment struct {
	tenant        int64
	task          string
	input, output []byte
	put           bool
}

func validLoopbackEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Hostname() != "127.0.0.1" || u.Path != "/config" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	port, err := strconv.Atoi(u.Port())
	return err == nil && port > 0 && port <= 65535 && endpoint == u.Scheme+"://127.0.0.1:"+strconv.Itoa(port)+"/config"
}

func NewLoopbackHTTPBackend(endpoint string, recorder Recorder) (*LoopbackHTTPBackend, error) {
	u, _ := url.Parse(endpoint)
	if !validLoopbackEndpoint(endpoint) || u.Scheme != "http" || recorder == nil {
		return nil, ErrDenied
	}
	return newLoopbackHTTPBackend(endpoint, recorder, nil)
}

func newLoopbackHTTPBackend(endpoint string, recorder Recorder, tlsConfig *tls.Config) (*LoopbackHTTPBackend, error) {
	u, _ := url.Parse(endpoint)
	host := u.Host
	transport := &http.Transport{TLSClientConfig: tlsConfig, TLSHandshakeTimeout: 2 * time.Second, MaxResponseHeaderBytes: 8192, Proxy: nil, DisableKeepAlives: true, DisableCompression: true, ResponseHeaderTimeout: 2 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != host {
				return nil, ErrDenied
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", host)
		}}
	sum := sha256.Sum256([]byte("zds-loopback-config-v1:" + endpoint))
	return &LoopbackHTTPBackend{endpoint: endpoint, image: "sha256:" + hex.EncodeToString(sum[:]), recorder: recorder,
		client: &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrDenied }}, envs: map[string]*loopbackEnvironment{}}, nil
}

// NewGuardedLoopbackHTTPBackend pins mandatory staged policy at construction.
// Both requests and readback pass the same gate; returned bytes must retain exact
// config semantics or the request fails closed.
func NewGuardedLoopbackHTTPBackend(endpoint string, recorder Recorder, guard func(context.Context, int64, string, []byte) ([]byte, error)) (*LoopbackHTTPBackend, error) {
	if guard == nil {
		return nil, ErrDenied
	}
	b, err := NewLoopbackHTTPBackend(endpoint, recorder)
	if err != nil {
		return nil, err
	}
	b.guard = guard
	return b, nil
}
func (b *LoopbackHTTPBackend) Name() string     { return LoopbackHTTPBackendName }
func (b *LoopbackHTTPBackend) Image() string    { return b.image }
func (b *LoopbackHTTPBackend) Endpoint() string { return b.endpoint }

func validateLoopbackTask(t TaskSpec, endpoint string) error {
	if !validLoopbackEndpoint(endpoint) || t.Backend != LoopbackHTTPBackendName || t.Capabilities.Shell || t.Capabilities.Persistent || len(t.Capabilities.Secrets) != 0 || t.Capabilities.Network.Mode != "loopback" || !reflect.DeepEqual(t.Capabilities.Network.Allow, []string{endpoint}) || t.Limits.Retries != 0 || !reflect.DeepEqual(t.Command.Argv, []string{loopbackPut}) || !reflect.DeepEqual(t.Validation, []Validation{{Name: loopbackRead, Command: Command{Argv: []string{loopbackRead}}}}) || !reflect.DeepEqual(t.ExpectedArtifacts, []string{"response.json"}) || len(t.Inputs) != 1 {
		return ErrDenied
	}
	c, err := egress.DecodeLoopbackConfig(t.Inputs["config.json"])
	if err != nil || !c.Secure {
		return ErrDenied
	}
	return nil
}
func (b *LoopbackHTTPBackend) ValidateTask(t TaskSpec) error {
	if b == nil || t.Image != b.image || (b.auth != nil && t.TenantID != b.auth.TenantID) {
		return ErrDenied
	}
	return validateLoopbackTask(t, b.endpoint)
}
func (b *LoopbackHTTPBackend) Check(ctx context.Context, t TaskSpec) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return b.ValidateTask(t)
}
func (b *LoopbackHTTPBackend) Create(ctx context.Context, t TaskSpec) (ExecutionEnvironment, error) {
	if err := b.Check(ctx, t); err != nil {
		return ExecutionEnvironment{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.next++
	e := ExecutionEnvironment{ID: fmt.Sprintf("loopback-%d", b.next), Backend: b.Name(), Image: b.image}
	b.envs[e.ID] = &loopbackEnvironment{tenant: t.TenantID, task: t.TaskID}
	return e, nil
}
func (b *LoopbackHTTPBackend) environment(e ExecutionEnvironment) (*loopbackEnvironment, error) {
	s := b.envs[e.ID]
	if s == nil || e.Backend != b.Name() || e.Image != b.image {
		return nil, ErrDenied
	}
	return s, nil
}
func (b *LoopbackHTTPBackend) Start(ctx context.Context, e ExecutionEnvironment) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	_, err := b.environment(e)
	return err
}
func (b *LoopbackHTTPBackend) Upload(ctx context.Context, e ExecutionEnvironment, name string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c, err := egress.DecodeLoopbackConfig(data)
	if err != nil || !c.Secure || name != "config.json" {
		return ErrDenied
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	s, err := b.environment(e)
	if err != nil {
		return err
	}
	if s.input != nil || s.put {
		return ErrDenied
	}
	s.input = bytes.Clone(data)
	return nil
}
func (b *LoopbackHTTPBackend) request(ctx context.Context, tenant int64, task, method string, payload []byte) (result []byte, requestErr error) {
	if tenant < 1 || !validID(task) || (method != http.MethodGet && method != http.MethodPut) {
		return nil, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if b.auth != nil {
		defer func() {
			reason := "ok"
			if requestErr != nil {
				reason = connectorFailureCategory(requestErr)
			}
			if b.recorder.Record(Event{Type: "connector.request.completed", TenantID: b.auth.TenantID, TaskID: task, At: time.Now().UTC(), Data: map[string]string{"category": reason, "method": method, "environment": b.auth.Environment}}) != nil {
				result = nil
				requestErr = errors.New("connector audit failed")
			}
		}()
		if tenant != b.auth.TenantID {
			return nil, ErrDenied
		}
		if err := b.auth.Authorize(ctx, tenant, b.auth.Environment, task, method); err != nil {
			return nil, ErrDenied
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// A caller context can narrow this fixed sanitized-wire policy, never be
	// silently relabeled as public by the HTTP transport.
	class, scoped := modelrouter.ClassificationFromContext(ctx)
	if modelrouter.ValidateClassification(ctx) != nil || (scoped && class != modelrouter.ClassificationPublic) {
		if b.recorder.Record(Event{Type: "egress.loopback", TenantID: tenant, TaskID: task, At: time.Now().UTC(), Data: map[string]string{"action": "deny", "reason": "classification_scope"}}) != nil {
			return nil, errors.New("loopback egress audit failed")
		}
		return nil, ErrDenied
	}
	var decision egress.LoopbackDecision
	if method == http.MethodPut {
		c, err := egress.DecodeLoopbackConfig(payload)
		if err != nil || !c.Secure {
			return nil, ErrDenied
		}
		_, decision, err = egress.PrepareLoopbackConfig(modelrouter.ClassificationPublic, c.Secure, c.Note)
		if err != nil {
			return nil, ErrDenied
		}
	} else {
		_, decision, _ = egress.PrepareLoopbackConfig(modelrouter.ClassificationPublic, false, "")
		empty := sha256.Sum256(nil)
		decision.Digest = hex.EncodeToString(empty[:])
	}
	// The binding hashes the constructor-pinned endpoint; audit never carries
	// arbitrary URLs, request/response bodies or raw network errors.
	binding := sha256.Sum256([]byte(b.endpoint))
	event := Event{Type: "egress.loopback", TenantID: tenant, TaskID: task, At: time.Now().UTC(), Data: struct {
		Decision    egress.LoopbackDecision `json:"decision"`
		Method      string                  `json:"method"`
		Destination [32]byte                `json:"destination"`
	}{decision, method, binding}}
	if b.recorder.Record(event) != nil {
		return nil, errors.New("loopback egress audit failed")
	}
	if b.guard != nil {
		guarded, err := b.guard(ctx, tenant, method, payload)
		if err != nil || !bytes.Equal(guarded, payload) {
			return nil, ErrDenied
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, b.endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, ErrDenied
	}
	req.Header.Set("Content-Type", "application/json")
	var credentialToken string
	if b.auth != nil {
		credential, err := b.auth.ResolveCredential(ctx, b.auth.CredentialRef)
		if err != nil || !validConnectorCredential(credential, *b.auth, time.Now()) {
			return nil, ErrConnectorCredential
		}
		credentialToken = credential.Credential.Password
		if bytes.Contains(payload, []byte(credentialToken)) {
			return nil, ErrDenied
		}
		req.Header.Set("Authorization", "Bearer "+credentialToken)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, context.DeadlineExceeded
		}
		var verification *tls.CertificateVerificationError
		if errors.As(err, &verification) {
			return nil, ErrConnectorTLS
		}
		return nil, ErrConnectorTransport
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, ErrConnectorAuthentication
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, ErrConnectorRateLimited
	}
	if resp.StatusCode != http.StatusOK {
		return nil, ErrConnectorStatus
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil {
		return nil, ErrConnectorPartialResponse
	}
	if credentialToken != "" && bytes.Contains(raw, []byte(credentialToken)) {
		return nil, ErrDenied
	}
	if _, err = egress.DecodeLoopbackConfig(raw); err != nil {
		return nil, ErrConnectorMalformedResponse
	}
	if b.guard != nil {
		guarded, err := b.guard(ctx, tenant, "response", raw)
		if err != nil || !bytes.Equal(guarded, raw) {
			return nil, ErrDenied
		}
	}
	return raw, nil
}

// Observe makes a fresh GET using the independently pinned readback path. It
// returns only a bounded canonical secret-screened config; not a success claim.
func (b *LoopbackHTTPBackend) Observe(ctx context.Context, tenantID int64, taskID string) ([]byte, error) {
	return b.request(ctx, tenantID, taskID, http.MethodGet, nil)
}
func (b *LoopbackHTTPBackend) Execute(ctx context.Context, e ExecutionEnvironment, c Command, limit int) (CommandResult, error) {
	started := time.Now()
	out := CommandResult{}
	if limit < 1 || limit > 1<<20 {
		return out, ErrDenied
	}
	b.mu.Lock()
	s, err := b.environment(e)
	if err != nil {
		b.mu.Unlock()
		return out, err
	}
	tenant, task, input := s.tenant, s.task, bytes.Clone(s.input)
	method := ""
	switch {
	case reflect.DeepEqual(c.Argv, []string{loopbackPut}):
		if s.put || len(input) == 0 {
			b.mu.Unlock()
			return out, ErrDenied
		}
		s.put = true
		method = http.MethodPut
	case reflect.DeepEqual(c.Argv, []string{loopbackRead}):
		if !s.put || len(input) == 0 {
			b.mu.Unlock()
			return out, ErrDenied
		}
		method = http.MethodGet
	default:
		b.mu.Unlock()
		return out, ErrDenied
	}
	b.mu.Unlock()
	payload := input
	if method == http.MethodGet {
		payload = nil
	}
	raw, err := b.request(ctx, tenant, task, method, payload)
	out.Duration = time.Since(started)
	if err != nil {
		return out, err
	}
	if len(raw) > limit {
		return out, ErrOutputLimit
	}
	if method == http.MethodGet && !bytes.Equal(raw, input) {
		return out, errors.New("loopback configuration verification failed")
	}
	b.mu.Lock()
	if current, _ := b.environment(e); current != nil {
		current.output = bytes.Clone(raw)
	}
	b.mu.Unlock()
	// Journals hold a digest, never response bodies or notes.
	sum := sha256.Sum256(raw)
	out.Stdout = "config-sha256:" + hex.EncodeToString(sum[:])
	return out, nil
}
func (b *LoopbackHTTPBackend) Download(ctx context.Context, e ExecutionEnvironment, name string, limit int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	s, err := b.environment(e)
	if err != nil {
		return nil, err
	}
	if name != "response.json" || s.output == nil {
		return nil, ErrDenied
	}
	if len(s.output) > limit {
		return nil, ErrOutputLimit
	}
	return bytes.Clone(s.output), nil
}
func (b *LoopbackHTTPBackend) Stop(context.Context, ExecutionEnvironment) error {
	return ErrUnsupported
}
func (b *LoopbackHTTPBackend) Destroy(_ context.Context, e ExecutionEnvironment) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, err := b.environment(e); err != nil {
		return err
	}
	delete(b.envs, e.ID)
	return nil
}
func (b *LoopbackHTTPBackend) Status(ctx context.Context, e ExecutionEnvironment) (string, error) {
	if err := b.Start(ctx, e); err != nil {
		return "", err
	}
	return "ready", nil
}

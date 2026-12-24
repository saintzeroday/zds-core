package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/saintzeroday/zds-core/agent"
)

// Client talks to the ZDS Core API server.
type Client struct {
	baseURL    string
	apiKey     string // shared admin key; optional once enrolled with a token
	agentToken string // this agent's own credential, issued at registration
	httpClient *http.Client
}

// NewClient builds the agent's HTTP client to the ZDS server, wiring the
// pin/mTLS-aware TLS config (server cert pinning + optional per-agent client cert).
func NewClient(baseURL, apiKey string, insecure bool, serverPin string, clientCert *tls.Certificate) *Client {
	return &Client{
		baseURL: baseURL,
		apiKey:  apiKey,
		httpClient: &http.Client{
			Timeout:       30 * time.Second,
			Transport:     &http.Transport{TLSClientConfig: agentTLSConfig(insecure, serverPin, clientCert)},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Register enrolls this agent with the server (POST /api/v1/agents/register).
func (c *Client) Register(req *agent.RegistrationRequest) (*agent.RegistrationResponse, error) {
	var resp agent.RegistrationResponse
	if err := c.post("/api/v1/agents/register", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Heartbeat reports liveness/health and receives any pending commands.
func (c *Client) Heartbeat(req *agent.HeartbeatRequest) (*agent.HeartbeatResponse, error) {
	var resp agent.HeartbeatResponse
	if err := c.post("/api/v1/agents/heartbeat", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// SubmitResults uploads a collection cycle's results to the server.
func (c *Client) SubmitResults(req *agent.ResultSubmission) (*agent.ResultResponse, error) {
	return c.SubmitResultsContext(context.Background(), req)
}

func (c *Client) SubmitResultsContext(ctx context.Context, req *agent.ResultSubmission) (*agent.ResultResponse, error) {
	var resp agent.ResultResponse
	path := "/api/v1/agents/results"
	if req.SubmissionID != "" {
		path += "/v2"
	}
	if err := c.postContext(ctx, path, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// PostTaskResultV2 never retries through the legacy endpoint after an ambiguous
// failure. The acknowledgement must bind this task and exact retained content.
func (c *Client) PostTaskResultV2(ctx context.Context, agentID, taskID string, body agent.TaskResultSubmission) error {
	var ack agent.TaskResultResponse
	path := fmt.Sprintf("/api/v1/agents/%s/tasks/%s/result/v2", url.PathEscape(agentID), url.PathEscape(taskID))
	if err := c.postContext(ctx, path, body, &ack); err != nil {
		return err
	}
	if ack.Status != "recorded" || ack.TaskID != taskID || ack.ContentSHA256 != agent.TaskResultDigest(body) {
		return fmt.Errorf("task acknowledgement does not bind retained result")
	}
	return nil
}

// PollTasks fetches pending dispatched tasks (the offline fallback to the push stream).
func (c *Client) PollTasks(agentID string) (*agent.TaskPollResponse, error) {
	var resp agent.TaskPollResponse
	if err := c.get(fmt.Sprintf("/api/v1/agents/%s/tasks", agentID), &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// PostTaskResult reports the outcome of a dispatched task back to the server.
func (c *Client) PostTaskResult(agentID, taskID, status, result string, exitCode int, errStr string) error {
	body := map[string]interface{}{
		"status": status, "result": result, "exit_code": exitCode, "error": errStr,
	}
	return c.post(fmt.Sprintf("/api/v1/agents/%s/tasks/%s/result", agentID, taskID), body, nil)
}

func (c *Client) post(path string, body interface{}, out interface{}) error {
	return c.postContext(context.Background(), path, body, out)
}

func (c *Client) postContext(ctx context.Context, path string, body interface{}, out interface{}) error {
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshaling request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", c.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	setAuthHeaders(req.Header, c.apiKey, c.agentToken)

	return c.doRequest(req, out)
}

func (c *Client) get(path string, out interface{}) error {
	req, err := http.NewRequest("GET", c.baseURL+path, nil)
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}
	setAuthHeaders(req.Header, c.apiKey, c.agentToken)

	return c.doRequest(req, out)
}

// setAuthHeaders adds the agent's credentials. The server prefers the agent
// token (scoped to this agent) and falls back to the API key when present.
func setAuthHeaders(h http.Header, apiKey, agentToken string) {
	if agentToken != "" {
		h.Set("X-Agent-Token", agentToken)
	}
	if apiKey != "" {
		h.Set("X-API-Key", apiKey)
	}
}

func (c *Client) doRequest(req *http.Request, out interface{}) error {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("http request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, (10<<20)+1))
	if err != nil {
		return fmt.Errorf("reading response: %w", err)
	}
	if len(body) > 10<<20 {
		return fmt.Errorf("server response exceeds agent limit")
	}

	if resp.StatusCode >= 300 {
		return fmt.Errorf("server returned %d", resp.StatusCode)
	}

	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("decoding response: %w", err)
		}
	}
	return nil
}

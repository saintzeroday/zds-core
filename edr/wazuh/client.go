package wazuh

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Client connects to the Wazuh Manager REST API (default port 55000).
//
// Alerts are NOT served by the Manager API in Wazuh 4.x — they live in the
// Wazuh Indexer (OpenSearch). Set the indexer connection via SetIndexer to pull
// alerts; without it, alert sync is skipped rather than hitting a dead endpoint.
type Client struct {
	baseURL    string
	user       string
	password   string
	token      string
	httpClient *http.Client
	mu         sync.Mutex

	// Wazuh Indexer (OpenSearch) connection for alerts. Optional.
	indexerURL      string
	indexerUser     string
	indexerPassword string
}

// SetIndexer configures the Wazuh Indexer (OpenSearch) connection used to pull
// alerts. The indexer typically listens on :9200 with HTTP basic auth.
func (c *Client) SetIndexer(url, user, password string) {
	c.indexerURL = url
	c.indexerUser = user
	c.indexerPassword = password
}

// NewClient creates a Wazuh API client.
// insecure=true skips TLS verification (common for self-signed certs).
func NewClient(baseURL, user, password string, insecure bool) *Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if insecure {
		transport.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec // user-requested for self-signed certs
	}
	return &Client{
		baseURL:  baseURL,
		user:     user,
		password: password,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
		},
	}
}

// Authenticate gets a JWT token from Wazuh.
func (c *Client) Authenticate() error {
	req, err := http.NewRequest(http.MethodPost, c.baseURL+"/security/user/authenticate", nil)
	if err != nil {
		return fmt.Errorf("creating auth request: %w", err)
	}
	req.SetBasicAuth(c.user, c.password)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("authenticating with wazuh: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("wazuh auth failed with status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 25<<20))
	if err != nil {
		return fmt.Errorf("reading auth response: %w", err)
	}

	var authResp AuthResponse
	if err := json.Unmarshal(body, &authResp); err != nil {
		return fmt.Errorf("parsing auth response: %w", err)
	}

	if authResp.Data.Token == "" {
		return fmt.Errorf("wazuh returned empty token")
	}

	c.mu.Lock()
	c.token = authResp.Data.Token
	c.mu.Unlock()

	return nil
}

// doRequest makes an authenticated request, auto-refreshing token on 401.
func (c *Client) doRequest(method, path string, body io.Reader) ([]byte, error) {
	c.mu.Lock()
	token := c.token
	c.mu.Unlock()

	if token == "" {
		if err := c.Authenticate(); err != nil {
			return nil, err
		}
		c.mu.Lock()
		token = c.token
		c.mu.Unlock()
	}

	respBody, statusCode, err := c.rawRequest(method, path, body, token)
	if err != nil {
		return nil, err
	}

	// retry once on 401 with fresh token
	if statusCode == http.StatusUnauthorized {
		if err := c.Authenticate(); err != nil {
			return nil, fmt.Errorf("re-authenticating after 401: %w", err)
		}
		c.mu.Lock()
		token = c.token
		c.mu.Unlock()

		respBody, statusCode, err = c.rawRequest(method, path, body, token)
		if err != nil {
			return nil, err
		}
	}

	if statusCode < 200 || statusCode >= 300 {
		return nil, fmt.Errorf("wazuh api %s %s returned status %d", method, path, statusCode)
	}

	return respBody, nil
}

func (c *Client) rawRequest(method, path string, body io.Reader, token string) ([]byte, int, error) {
	req, err := http.NewRequest(method, c.baseURL+path, body)
	if err != nil {
		return nil, 0, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("executing request %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("reading response body: %w", err)
	}

	return respBody, resp.StatusCode, nil
}

// ListAgents returns agents with pagination.
func (c *Client) ListAgents(limit, offset int) ([]Agent, int, error) {
	path := fmt.Sprintf("/agents?limit=%d&offset=%d", limit, offset)
	body, err := c.doRequest(http.MethodGet, path, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("listing agents: %w", err)
	}

	var resp ListResponse[Agent]
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("parsing agent list: %w", err)
	}

	return resp.Data.AffectedItems, resp.Data.TotalAffected, nil
}

// GetAgent returns a single agent by ID.
func (c *Client) GetAgent(id string) (*Agent, error) {
	path := fmt.Sprintf("/agents?agents_list=%s", id)
	body, err := c.doRequest(http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("getting agent %s: %w", id, err)
	}

	var resp ListResponse[Agent]
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing agent response: %w", err)
	}

	if len(resp.Data.AffectedItems) == 0 {
		return nil, fmt.Errorf("agent %s not found", id)
	}

	return &resp.Data.AffectedItems[0], nil
}

// AgentOverview returns agent status summary counts.
func (c *Client) AgentOverview() (*AgentOverview, error) {
	body, err := c.doRequest(http.MethodGet, "/overview/agents", nil)
	if err != nil {
		return nil, fmt.Errorf("getting agent overview: %w", err)
	}

	// The overview endpoint wraps data differently
	var raw struct {
		Data struct {
			Connection AgentOverview `json:"connection"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("parsing agent overview: %w", err)
	}

	return &raw.Data.Connection, nil
}

// RestartAgent restarts a single agent by ID.
func (c *Client) RestartAgent(id string) error {
	path := fmt.Sprintf("/agents/%s/restart", id)
	_, err := c.doRequest(http.MethodPut, path, nil)
	if err != nil {
		return fmt.Errorf("restarting agent %s: %w", id, err)
	}
	return nil
}

// DeleteAgent deletes a single agent by ID.
func (c *Client) DeleteAgent(id string) error {
	path := fmt.Sprintf("/agents?agents_list=%s&status=all&older_than=0s", id)
	_, err := c.doRequest(http.MethodDelete, path, nil)
	if err != nil {
		return fmt.Errorf("deleting agent %s: %w", id, err)
	}
	return nil
}

// ListAlerts returns alerts with pagination from the Wazuh Indexer.
//
// Wazuh 4.x removed the Manager API /alerts endpoint (it 404s); alerts are stored
// in the Wazuh Indexer (OpenSearch) under the wazuh-alerts-* indices. When no
// indexer is configured this returns no alerts and no error, so an agents/vulns
// sync still succeeds instead of failing on a dead endpoint.
func (c *Client) ListAlerts(limit, offset int) ([]Alert, int, error) {
	if c.indexerURL == "" {
		return nil, 0, nil
	}
	return c.listAlertsFromIndexer(limit, offset)
}

// indexerSearchResponse is the subset of an OpenSearch _search response we need.
// Each hit's _source is a raw Wazuh alert document, whose field shape matches the
// Alert struct (rule, agent, timestamp, ...).
type indexerSearchResponse struct {
	Hits struct {
		Total struct {
			Value int `json:"value"`
		} `json:"total"`
		Hits []struct {
			Source Alert `json:"_source"`
		} `json:"hits"`
	} `json:"hits"`
}

func (c *Client) listAlertsFromIndexer(limit, offset int) ([]Alert, int, error) {
	query := fmt.Sprintf(`{"size":%d,"from":%d,"sort":[{"timestamp":{"order":"desc"}}],"query":{"match_all":{}}}`, limit, offset)
	url := strings.TrimRight(c.indexerURL, "/") + "/wazuh-alerts-*/_search"

	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(query))
	if err != nil {
		return nil, 0, fmt.Errorf("creating indexer request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.indexerUser != "" {
		req.SetBasicAuth(c.indexerUser, c.indexerPassword)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("querying wazuh indexer: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 25<<20))
	if err != nil {
		return nil, 0, fmt.Errorf("reading indexer response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("wazuh indexer returned status %d", resp.StatusCode)
	}

	var sr indexerSearchResponse
	if err := json.Unmarshal(body, &sr); err != nil {
		return nil, 0, fmt.Errorf("parsing indexer response: %w", err)
	}

	alerts := make([]Alert, 0, len(sr.Hits.Hits))
	for _, h := range sr.Hits.Hits {
		alerts = append(alerts, h.Source)
	}
	return alerts, sr.Hits.Total.Value, nil
}

// ListAgentVulns returns vulnerabilities for a specific agent.
func (c *Client) ListAgentVulns(agentID string, limit, offset int) ([]AgentVuln, int, error) {
	path := fmt.Sprintf("/vulnerability/%s?limit=%d&offset=%d", agentID, limit, offset)
	body, err := c.doRequest(http.MethodGet, path, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("listing vulns for agent %s: %w", agentID, err)
	}

	var resp ListResponse[AgentVuln]
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("parsing vuln list: %w", err)
	}

	return resp.Data.AffectedItems, resp.Data.TotalAffected, nil
}

// ListSyscheckEvents returns file integrity monitoring events for an agent.
func (c *Client) ListSyscheckEvents(agentID string, limit, offset int) ([]SyscheckEvent, int, error) {
	path := fmt.Sprintf("/syscheck/%s?limit=%d&offset=%d", agentID, limit, offset)
	body, err := c.doRequest(http.MethodGet, path, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("listing syscheck for agent %s: %w", agentID, err)
	}

	var resp ListResponse[SyscheckEvent]
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("parsing syscheck list: %w", err)
	}

	return resp.Data.AffectedItems, resp.Data.TotalAffected, nil
}

// RunSyscheck triggers a file integrity monitoring scan on an agent.
func (c *Client) RunSyscheck(agentID string) error {
	path := fmt.Sprintf("/syscheck/%s", agentID)
	_, err := c.doRequest(http.MethodPut, path, nil)
	if err != nil {
		return fmt.Errorf("triggering syscheck for agent %s: %w", agentID, err)
	}
	return nil
}

// ManagerStatus returns daemon status information from the Wazuh manager.
func (c *Client) ManagerStatus() (*ManagerStatus, error) {
	body, err := c.doRequest(http.MethodGet, "/manager/status", nil)
	if err != nil {
		return nil, fmt.Errorf("getting manager status: %w", err)
	}

	var status ManagerStatus
	if err := json.Unmarshal(body, &status); err != nil {
		return nil, fmt.Errorf("parsing manager status: %w", err)
	}

	return &status, nil
}

// ListRules returns detection rules with pagination.
func (c *Client) ListRules(limit, offset int) ([]Rule, int, error) {
	path := fmt.Sprintf("/rules?limit=%d&offset=%d", limit, offset)
	body, err := c.doRequest(http.MethodGet, path, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("listing rules: %w", err)
	}

	var resp ListResponse[Rule]
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("parsing rule list: %w", err)
	}

	return resp.Data.AffectedItems, resp.Data.TotalAffected, nil
}

// ListGroups returns all agent groups.
func (c *Client) ListGroups() ([]AgentGroup, error) {
	body, err := c.doRequest(http.MethodGet, "/groups", nil)
	if err != nil {
		return nil, fmt.Errorf("listing groups: %w", err)
	}

	var resp ListResponse[AgentGroup]
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing group list: %w", err)
	}

	return resp.Data.AffectedItems, nil
}

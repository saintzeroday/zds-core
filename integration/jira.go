package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/internal/netsec"
)

const maxIntegrationResponseBytes = 4 << 20 // 4 MB

func defaultOutboundClient() *http.Client {
	if os.Getenv("ZDS_ALLOW_PRIVATE_INTEGRATIONS") == "1" {
		return &http.Client{Timeout: 30 * time.Second}
	}
	return netsec.NewSafeClient(30 * time.Second)
}

// JiraClient defines the interface for creating Jira tickets.
type JiraClient interface {
	CreateTicket(intg *Integration, title, description, severity string) (*SyncResult, error)
	TestConnection(intg *Integration) error
}

// NewJiraClient returns an SSRF-safe HTTP-based Jira client.
// Set ZDS_ALLOW_PRIVATE_INTEGRATIONS=1 to allow self-hosted internal Jira instances.
func NewJiraClient() JiraClient {
	return NewJiraClientWithHTTP(defaultOutboundClient())
}

// NewJiraClientWithHTTP returns a Jira client using the supplied *http.Client (useful in tests).
func NewJiraClientWithHTTP(c *http.Client) JiraClient {
	if c == nil {
		c = defaultOutboundClient()
	}
	return &jiraHTTPClient{client: c}
}

type jiraHTTPClient struct {
	client *http.Client
}

// ValidateJiraConfig checks that required Jira config fields are present.
func ValidateJiraConfig(config map[string]string) error {
	if config["url"] == "" {
		return fmt.Errorf("jira config missing required field: url")
	}
	if config["project"] == "" {
		return fmt.Errorf("jira config missing required field: project")
	}
	if config["token"] == "" {
		return fmt.Errorf("jira config missing required field: token")
	}
	return nil
}

// JiraSeverityToPriority maps ZDS severity levels to Jira priority names.
func JiraSeverityToPriority(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "Highest"
	case "high":
		return "High"
	case "medium":
		return "Medium"
	case "low":
		return "Low"
	default:
		return "Medium"
	}
}

// CreateTicket creates a Jira issue for the given integration and returns the sync result.
func (c *jiraHTTPClient) CreateTicket(intg *Integration, title, description, severity string) (*SyncResult, error) {
	if err := ValidateJiraConfig(intg.Config); err != nil {
		return &SyncResult{
			IntegrationID: intg.ID,
			Action:        "create_ticket",
			Success:       false,
			Error:         err.Error(),
			Timestamp:     time.Now(),
		}, err
	}

	priority := JiraSeverityToPriority(severity)
	payload := map[string]interface{}{
		"fields": map[string]interface{}{
			"project": map[string]string{
				"key": intg.Config["project"],
			},
			"summary":     title,
			"description": description,
			"issuetype": map[string]string{
				"name": "Bug",
			},
			"priority": map[string]string{
				"name": priority,
			},
			"labels": []string{"zds-security", "vulnerability"},
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling jira payload: %w", err)
	}

	url := strings.TrimRight(intg.Config["url"], "/") + "/rest/api/2/issue"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating jira request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	// Auth: if email is set, use Basic auth (email:token). Otherwise Bearer.
	if intg.Config["email"] != "" {
		req.SetBasicAuth(intg.Config["email"], intg.Config["token"])
	} else {
		req.Header.Set("Authorization", "Bearer "+intg.Config["token"])
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return &SyncResult{
			IntegrationID: intg.ID,
			Action:        "create_ticket",
			Success:       false,
			Error:         err.Error(),
			Timestamp:     time.Now(),
		}, err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxIntegrationResponseBytes))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err := fmt.Errorf("jira api returned %d: %s", resp.StatusCode, string(respBody))
		return &SyncResult{
			IntegrationID: intg.ID,
			Action:        "create_ticket",
			Success:       false,
			Error:         err.Error(),
			Timestamp:     time.Now(),
		}, err
	}

	var result map[string]interface{}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("parsing jira response: %w", err)
	}

	issueKey, _ := result["key"].(string)

	return &SyncResult{
		IntegrationID: intg.ID,
		Action:        "create_ticket",
		ExternalID:    issueKey,
		Success:       true,
		Timestamp:     time.Now(),
	}, nil
}

// TestConnection verifies the Jira integration credentials and reachability.
func (c *jiraHTTPClient) TestConnection(intg *Integration) error {
	if err := ValidateJiraConfig(intg.Config); err != nil {
		return err
	}

	url := strings.TrimRight(intg.Config["url"], "/") + "/rest/api/2/myself"
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("creating jira test request: %w", err)
	}

	if intg.Config["email"] != "" {
		req.SetBasicAuth(intg.Config["email"], intg.Config["token"])
	} else {
		req.Header.Set("Authorization", "Bearer "+intg.Config["token"])
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("jira connection test failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jira connection test returned status %d", resp.StatusCode)
	}
	return nil
}

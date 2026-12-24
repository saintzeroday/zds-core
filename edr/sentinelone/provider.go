package sentinelone

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/edr"
)

// Provider implements edr.EDRProvider for SentinelOne.
type Provider struct {
	baseURL    string
	apiToken   string
	httpClient *http.Client
}

// NewProvider creates a SentinelOne EDRProvider from config.
// Required keys: base_url, api_token.
func NewProvider(config map[string]string) (edr.EDRProvider, error) {
	baseURL := strings.TrimRight(config["base_url"], "/")
	if baseURL == "" {
		return nil, fmt.Errorf("sentinelone requires base_url")
	}
	if config["api_token"] == "" {
		return nil, fmt.Errorf("sentinelone requires api_token")
	}

	return &Provider{
		baseURL:    baseURL,
		apiToken:   config["api_token"],
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}, nil
}

// Name returns the provider identifier "sentinelone".
func (p *Provider) Name() string { return "sentinelone" }

// Authenticate validates the API token by making a test request.
func (p *Provider) Authenticate() error {
	_, err := p.doGet("/web/api/v2.1/system/info")
	if err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}
	return nil
}

func (p *Provider) doGet(path string) ([]byte, error) {
	req, err := http.NewRequest("GET", p.baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", "APIToken "+p.apiToken)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("api error (status %d): %s", resp.StatusCode, body)
	}

	return body, nil
}

// ListEndpoints fetches SentinelOne agents and normalizes them into endpoints.
func (p *Provider) ListEndpoints(limit, offset int) ([]edr.NormalizedEndpoint, int, error) {
	path := fmt.Sprintf("/web/api/v2.1/agents?limit=%d&skip=%d", limit, offset)
	body, err := p.doGet(path)
	if err != nil {
		return nil, 0, fmt.Errorf("listing agents: %w", err)
	}

	var resp AgentResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("decoding agents: %w", err)
	}

	endpoints := make([]edr.NormalizedEndpoint, 0, len(resp.Data))
	for _, a := range resp.Data {
		status := "inactive"
		if a.IsActive {
			status = "active"
		}
		if a.NetworkStatus == "disconnected" {
			status = "inactive"
		}
		status = edr.NormalizeStatus("sentinelone", networkStatusToStatus(a))

		ip := a.LastIPToMgmt
		if ip == "" {
			ip = a.ExternalIP
		}

		var tags []string
		if a.Tags != nil {
			for _, t := range a.Tags.SentinelOne {
				tags = append(tags, t.Name)
			}
		}
		if a.GroupName != "" {
			tags = append(tags, a.GroupName)
		}

		endpoints = append(endpoints, edr.NormalizedEndpoint{
			ExternalID:   a.ID,
			Hostname:     a.ComputerName,
			IP:           ip,
			OSFamily:     a.OSType,
			OSVersion:    a.OSVersion,
			Status:       status,
			LastSeen:     a.LastActiveDate,
			AgentVersion: a.AgentVersion,
			Tags:         tags,
		})
	}

	return endpoints, resp.Pagination.TotalItems, nil
}

// ListAlerts fetches SentinelOne threats and normalizes them into alerts.
func (p *Provider) ListAlerts(limit, offset int) ([]edr.NormalizedAlert, int, error) {
	path := fmt.Sprintf("/web/api/v2.1/threats?limit=%d&skip=%d", limit, offset)
	body, err := p.doGet(path)
	if err != nil {
		return nil, 0, fmt.Errorf("listing threats: %w", err)
	}

	var resp ThreatResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("decoding threats: %w", err)
	}

	alerts := make([]edr.NormalizedAlert, 0, len(resp.Data))
	for i := range resp.Data {
		resp.Data[i].Flatten()
		t := resp.Data[i]
		severity := classificationToSeverity(t.ConfidenceLevel)

		var mitreIDs []string
		for _, m := range t.MITRETechniques {
			if m.Technique.ID != "" {
				mitreIDs = append(mitreIDs, m.Technique.ID)
			}
		}

		category := edr.NormalizeCategory("sentinelone", t.Classification)

		alerts = append(alerts, edr.NormalizedAlert{
			ExternalID:  t.ID,
			EndpointID:  t.AgentID,
			Timestamp:   t.CreatedAt,
			Severity:    severity,
			Title:       t.ThreatName,
			Description: t.Classification + ": " + t.ThreatName,
			Category:    category,
			MITREIDs:    mitreIDs,
			RawData: map[string]interface{}{
				"classification":        t.Classification,
				"classification_source": t.ClassificationSource,
				"confidence_level":      t.ConfidenceLevel,
				"detection_type":        t.DetectionType,
				"analyst_verdict":       t.AnalystVerdict,
				"incident_status":       t.IncidentStatus,
			},
		})
	}

	return alerts, resp.Pagination.TotalItems, nil
}

// ListVulnerabilities always returns an error; the SentinelOne provider does not support vulnerability data.
func (p *Provider) ListVulnerabilities(_ string, _, _ int) ([]edr.NormalizedVuln, int, error) {
	return nil, 0, fmt.Errorf("vulnerability listing not supported by SentinelOne provider")
}

// networkStatusToStatus maps SentinelOne agent state to a simple status string.
func networkStatusToStatus(a Agent) string {
	if !a.IsActive {
		return "offline"
	}
	switch a.NetworkStatus {
	case "connected":
		return "online"
	case "disconnected":
		return "offline"
	default:
		return "offline"
	}
}

// classificationToSeverity maps SentinelOne confidence level to ZDS severity.
func classificationToSeverity(confidence string) string {
	switch strings.ToLower(confidence) {
	case "malicious":
		return "critical"
	case "suspicious":
		return "high"
	case "n/a", "":
		return "medium"
	default:
		return "medium"
	}
}

func init() {
	edr.Register("sentinelone", NewProvider)
}

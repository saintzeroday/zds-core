package crowdstrike

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/edr"
)

// Provider implements edr.EDRProvider for CrowdStrike Falcon.
type Provider struct {
	baseURL      string
	clientID     string
	clientSecret string
	token        string
	tokenExpiry  time.Time
	httpClient   *http.Client
}

// NewProvider creates a CrowdStrike EDRProvider from config.
// Required keys: client_id, client_secret. Optional: base_url (defaults to US-1 cloud).
func NewProvider(config map[string]string) (edr.EDRProvider, error) {
	baseURL := config["base_url"]
	if baseURL == "" {
		baseURL = "https://api.crowdstrike.com"
	}
	baseURL = strings.TrimRight(baseURL, "/")

	if config["client_id"] == "" || config["client_secret"] == "" {
		return nil, fmt.Errorf("crowdstrike requires client_id and client_secret")
	}

	return &Provider{
		baseURL:      baseURL,
		clientID:     config["client_id"],
		clientSecret: config["client_secret"],
		httpClient:   &http.Client{Timeout: 30 * time.Second},
	}, nil
}

// Name returns the provider identifier "crowdstrike".
func (p *Provider) Name() string { return "crowdstrike" }

// Authenticate exchanges the API client credentials for an OAuth2 token.
func (p *Provider) Authenticate() error {
	data := url.Values{}
	data.Set("client_id", p.clientID)
	data.Set("client_secret", p.clientSecret)

	req, err := http.NewRequest("POST", p.baseURL+"/oauth2/token", strings.NewReader(data.Encode()))
	if err != nil {
		return fmt.Errorf("creating auth request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("authenticating: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("auth failed (status %d): %s", resp.StatusCode, body)
	}

	var tokenResp TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return fmt.Errorf("decoding auth response: %w", err)
	}

	p.token = tokenResp.AccessToken
	p.tokenExpiry = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	return nil
}

func (p *Provider) doGet(path string) ([]byte, error) {
	if p.token == "" || time.Now().After(p.tokenExpiry) {
		if err := p.Authenticate(); err != nil {
			return nil, err
		}
	}

	req, err := http.NewRequest("GET", p.baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.token)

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

func (p *Provider) doPost(path string, payload interface{}) ([]byte, error) {
	if p.token == "" || time.Now().After(p.tokenExpiry) {
		if err := p.Authenticate(); err != nil {
			return nil, err
		}
	}

	jsonData, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling request body: %w", err)
	}

	req, err := http.NewRequest("POST", p.baseURL+path, strings.NewReader(string(jsonData)))
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")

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

// ListEndpoints fetches Falcon device details and normalizes them into endpoints.
func (p *Provider) ListEndpoints(limit, offset int) ([]edr.NormalizedEndpoint, int, error) {
	// Step 1: query device IDs
	path := fmt.Sprintf("/devices/queries/devices/v1?limit=%d&offset=%d", limit, offset)
	body, err := p.doGet(path)
	if err != nil {
		return nil, 0, fmt.Errorf("querying devices: %w", err)
	}

	var queryResp DeviceQueryResponse
	if err := json.Unmarshal(body, &queryResp); err != nil {
		return nil, 0, fmt.Errorf("decoding device query: %w", err)
	}

	if len(queryResp.Resources) == 0 {
		return nil, queryResp.Meta.Pagination.Total, nil
	}

	// Step 2: get device details
	detailBody, err := p.doPost("/devices/entities/devices/v2", map[string][]string{
		"ids": queryResp.Resources,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("fetching device details: %w", err)
	}

	var detailResp DeviceDetailResponse
	if err := json.Unmarshal(detailBody, &detailResp); err != nil {
		return nil, 0, fmt.Errorf("decoding device details: %w", err)
	}

	endpoints := make([]edr.NormalizedEndpoint, 0, len(detailResp.Resources))
	for _, d := range detailResp.Resources {
		lastSeen := time.Now()
		if d.LastSeen != "" {
			if t, parseErr := time.Parse(time.RFC3339, d.LastSeen); parseErr == nil {
				lastSeen = t
			}
		}

		status := edr.NormalizeStatus("crowdstrike", d.Status)
		if d.ContainmentStatus == "contained" {
			status = "isolated"
		}

		ip := d.LocalIP
		if ip == "" {
			ip = d.ExternalIP
		}

		tags := append(d.Tags, d.GroupingTags...)

		endpoints = append(endpoints, edr.NormalizedEndpoint{
			ExternalID:   d.DeviceID,
			Hostname:     d.Hostname,
			IP:           ip,
			OSFamily:     d.PlatformName,
			OSVersion:    d.OSVersion,
			Status:       status,
			LastSeen:     lastSeen,
			AgentVersion: d.AgentVersion,
			Tags:         tags,
		})
	}

	return endpoints, queryResp.Meta.Pagination.Total, nil
}

// ListAlerts fetches Falcon detections and normalizes them into alerts.
func (p *Provider) ListAlerts(limit, offset int) ([]edr.NormalizedAlert, int, error) {
	// Step 1: query detection IDs
	path := fmt.Sprintf("/detects/queries/detects/v1?limit=%d&offset=%d", limit, offset)
	body, err := p.doGet(path)
	if err != nil {
		return nil, 0, fmt.Errorf("querying detections: %w", err)
	}

	var queryResp DetectionQueryResponse
	if err := json.Unmarshal(body, &queryResp); err != nil {
		return nil, 0, fmt.Errorf("decoding detection query: %w", err)
	}

	if len(queryResp.Resources) == 0 {
		return nil, queryResp.Meta.Pagination.Total, nil
	}

	// Step 2: get detection details
	detailBody, err := p.doPost("/detects/entities/summaries/GET/v1", map[string][]string{
		"ids": queryResp.Resources,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("fetching detection details: %w", err)
	}

	var detailResp DetectionDetailResponse
	if err := json.Unmarshal(detailBody, &detailResp); err != nil {
		return nil, 0, fmt.Errorf("decoding detection details: %w", err)
	}

	alerts := make([]edr.NormalizedAlert, 0, len(detailResp.Resources))
	for _, d := range detailResp.Resources {
		severity := edr.NormalizeSeverity("crowdstrike", d.MaxSeverityDisplayName)

		var mitreIDs []string
		if d.TechniqueID != "" {
			mitreIDs = append(mitreIDs, d.TechniqueID)
		}
		for _, b := range d.Behaviors {
			if b.TechniqueID != "" {
				mitreIDs = append(mitreIDs, b.TechniqueID)
			}
		}

		category := edr.NormalizeCategory("crowdstrike", d.Tactic)

		alerts = append(alerts, edr.NormalizedAlert{
			ExternalID:  d.DetectionID,
			EndpointID:  d.DeviceID,
			Timestamp:   d.Timestamp,
			Severity:    severity,
			Title:       d.Technique + ": " + d.Description,
			Description: d.Description,
			Category:    category,
			MITREIDs:    mitreIDs,
			RawData: map[string]interface{}{
				"tactic":       d.Tactic,
				"technique":    d.Technique,
				"max_severity": d.MaxSeverity,
				"status":       d.Status,
			},
		})
	}

	return alerts, queryResp.Meta.Pagination.Total, nil
}

// ListVulnerabilities fetches Spotlight vulnerabilities and normalizes them.
func (p *Provider) ListVulnerabilities(agentID string, limit, offset int) ([]edr.NormalizedVuln, int, error) {
	path := fmt.Sprintf("/spotlight/queries/vulnerabilities/v1?filter=aid:'%s'&limit=%d&offset=%d", agentID, limit, offset)
	body, err := p.doGet(path)
	if err != nil {
		return nil, 0, fmt.Errorf("querying vulnerabilities: %w", err)
	}

	var queryResp VulnQueryResponse
	if err := json.Unmarshal(body, &queryResp); err != nil {
		return nil, 0, fmt.Errorf("decoding vuln query: %w", err)
	}

	if len(queryResp.Resources) == 0 {
		return nil, queryResp.Meta.Pagination.Total, nil
	}

	// Build IDs param
	idsParam := strings.Join(queryResp.Resources, "&ids=")
	detailBody, err := p.doGet("/spotlight/entities/vulnerabilities/v2?ids=" + idsParam)
	if err != nil {
		return nil, 0, fmt.Errorf("fetching vuln details: %w", err)
	}

	var detailResp VulnDetailResponse
	if err := json.Unmarshal(detailBody, &detailResp); err != nil {
		return nil, 0, fmt.Errorf("decoding vuln details: %w", err)
	}

	vulns := make([]edr.NormalizedVuln, 0, len(detailResp.Resources))
	for _, v := range detailResp.Resources {
		vulns = append(vulns, edr.NormalizedVuln{
			EndpointID:  v.AID,
			CVE:         v.CVE.ID,
			PackageName: v.App.ProductNameVersion,
			Severity:    edr.NormalizeSeverity("crowdstrike", v.CVE.Severity),
			CVSS3Score:  v.CVE.BaseScore,
		})
	}

	return vulns, queryResp.Meta.Pagination.Total, nil
}

func init() {
	edr.Register("crowdstrike", NewProvider)
}

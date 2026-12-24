package defender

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

// Provider implements edr.EDRProvider for Microsoft Defender for Endpoint.
type Provider struct {
	tenantID     string
	clientID     string
	clientSecret string
	baseURL      string
	token        string
	tokenExpiry  time.Time
	httpClient   *http.Client
}

// NewProvider creates a Defender EDRProvider from config.
// Required keys: tenant_id, client_id, client_secret.
func NewProvider(config map[string]string) (edr.EDRProvider, error) {
	if config["tenant_id"] == "" || config["client_id"] == "" || config["client_secret"] == "" {
		return nil, fmt.Errorf("defender requires tenant_id, client_id, and client_secret")
	}

	return &Provider{
		tenantID:     config["tenant_id"],
		clientID:     config["client_id"],
		clientSecret: config["client_secret"],
		baseURL:      "https://api.securitycenter.microsoft.com",
		httpClient:   &http.Client{Timeout: 30 * time.Second},
	}, nil
}

// Name returns the provider identifier "defender".
func (p *Provider) Name() string { return "defender" }

// Authenticate exchanges Azure AD client credentials for an OAuth2 token.
func (p *Provider) Authenticate() error {
	tokenURL := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", p.tenantID)

	data := url.Values{}
	data.Set("client_id", p.clientID)
	data.Set("client_secret", p.clientSecret)
	data.Set("scope", "https://api.securitycenter.microsoft.com/.default")
	data.Set("grant_type", "client_credentials")

	req, err := http.NewRequest("POST", tokenURL, strings.NewReader(data.Encode()))
	if err != nil {
		return fmt.Errorf("creating auth request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("authenticating: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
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

func (p *Provider) doGet(fullURL string) ([]byte, error) {
	if p.token == "" || time.Now().After(p.tokenExpiry) {
		if err := p.Authenticate(); err != nil {
			return nil, err
		}
	}

	req, err := http.NewRequest("GET", fullURL, nil)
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

// ListEndpoints fetches Defender machines and normalizes them into endpoints.
func (p *Provider) ListEndpoints(limit, offset int) ([]edr.NormalizedEndpoint, int, error) {
	apiURL := fmt.Sprintf("%s/api/machines?$top=%d&$skip=%d", p.baseURL, limit, offset)
	body, err := p.doGet(apiURL)
	if err != nil {
		return nil, 0, fmt.Errorf("listing machines: %w", err)
	}

	var resp MachineListResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("decoding machines: %w", err)
	}

	endpoints := make([]edr.NormalizedEndpoint, 0, len(resp.Value))
	for _, m := range resp.Value {
		ip := m.LastIPAddress
		if ip == "" {
			ip = m.LastExternalIP
		}

		status := edr.NormalizeStatus("defender", strings.ToLower(m.HealthStatus))

		endpoints = append(endpoints, edr.NormalizedEndpoint{
			ExternalID:   m.ID,
			Hostname:     m.ComputerDNSName,
			IP:           ip,
			OSFamily:     m.OSPlatform,
			OSVersion:    m.OSVersion,
			Status:       status,
			LastSeen:     m.LastSeen,
			AgentVersion: m.AgentVersion,
			Tags:         m.MachineTags,
		})
	}

	total := resp.Count
	if total == 0 {
		total = len(resp.Value)
	}

	return endpoints, total, nil
}

// ListAlerts fetches Defender alerts and normalizes them.
func (p *Provider) ListAlerts(limit, offset int) ([]edr.NormalizedAlert, int, error) {
	apiURL := fmt.Sprintf("%s/api/alerts?$top=%d&$skip=%d", p.baseURL, limit, offset)
	body, err := p.doGet(apiURL)
	if err != nil {
		return nil, 0, fmt.Errorf("listing alerts: %w", err)
	}

	var resp AlertListResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("decoding alerts: %w", err)
	}

	alerts := make([]edr.NormalizedAlert, 0, len(resp.Value))
	for _, a := range resp.Value {
		severity := edr.NormalizeSeverity("defender", a.Severity)
		category := edr.NormalizeCategory("defender", a.Category)

		alerts = append(alerts, edr.NormalizedAlert{
			ExternalID:  a.ID,
			EndpointID:  a.MachineID,
			Timestamp:   a.AlertCreationTime,
			Severity:    severity,
			Title:       a.Title,
			Description: a.Description,
			Category:    category,
			MITREIDs:    a.MitreTechniques,
			RawData: map[string]interface{}{
				"status":        a.Status,
				"threat_family": a.ThreatFamilyName,
				"category":      a.Category,
			},
		})
	}

	total := resp.Count
	if total == 0 {
		total = len(resp.Value)
	}

	return alerts, total, nil
}

// ListVulnerabilities fetches and normalizes vulnerabilities for a Defender machine.
func (p *Provider) ListVulnerabilities(agentID string, limit, offset int) ([]edr.NormalizedVuln, int, error) {
	apiURL := fmt.Sprintf("%s/api/vulnerabilities/machinesVulnerabilities?$filter=machineId eq '%s'&$top=%d&$skip=%d",
		p.baseURL, agentID, limit, offset)
	body, err := p.doGet(apiURL)
	if err != nil {
		return nil, 0, fmt.Errorf("listing vulnerabilities: %w", err)
	}

	var resp VulnListResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("decoding vulnerabilities: %w", err)
	}

	vulns := make([]edr.NormalizedVuln, 0, len(resp.Value))
	for _, v := range resp.Value {
		vulns = append(vulns, edr.NormalizedVuln{
			EndpointID:  v.MachineID,
			CVE:         v.CVEID,
			PackageName: v.ProductName,
			Version:     v.ProductVersion,
			Severity:    edr.NormalizeSeverity("defender", v.Severity),
			CVSS3Score:  v.CVSSv3,
		})
	}

	total := resp.Count
	if total == 0 {
		total = len(resp.Value)
	}

	return vulns, total, nil
}

func init() {
	edr.Register("defender", NewProvider)
}

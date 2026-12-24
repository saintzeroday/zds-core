package wazuh

import (
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/edr"
)

// defaultIsolateCommand is the Wazuh active-response command used to isolate a
// host. Wazuh has no built-in isolation primitive; isolation is performed by an
// active-response command configured on the manager (commonly a firewall-drop
// or a custom network-isolation script). Override via the "isolate_command"
// config key to match the deployment's configured AR name.
const defaultIsolateCommand = "firewall-drop0"

// Provider wraps the existing Wazuh Client to implement edr.EDRProvider.
type Provider struct {
	client         *Client
	isolateCommand string
}

// NewProvider creates a Wazuh EDRProvider from config.
// Required keys: url, user, password. Optional: insecure, isolate_command, and
// the Wazuh Indexer connection for alerts: indexer_url, indexer_user,
// indexer_password.
func NewProvider(config map[string]string) (edr.EDRProvider, error) {
	insecure := config["insecure"] == "true"
	client := NewClient(config["url"], config["user"], config["password"], insecure)
	if config["indexer_url"] != "" {
		client.SetIndexer(config["indexer_url"], config["indexer_user"], config["indexer_password"])
	}
	cmd := config["isolate_command"]
	if cmd == "" {
		cmd = defaultIsolateCommand
	}
	return &Provider{client: client, isolateCommand: cmd}, nil
}

// Name returns the provider identifier "wazuh".
func (p *Provider) Name() string { return "wazuh" }

// Authenticate obtains a session token from the Wazuh manager API.
func (p *Provider) Authenticate() error {
	return p.client.Authenticate()
}

// ListEndpoints fetches Wazuh agents and normalizes them into endpoints.
func (p *Provider) ListEndpoints(limit, offset int) ([]edr.NormalizedEndpoint, int, error) {
	agents, total, err := p.client.ListAgents(limit, offset)
	if err != nil {
		return nil, 0, err
	}

	var endpoints []edr.NormalizedEndpoint
	for _, a := range agents {
		if a.ID == "000" {
			continue // skip manager agent
		}

		lastSeen := time.Now()
		if a.LastKeepAlive != "" {
			if t, parseErr := time.Parse(time.RFC3339, a.LastKeepAlive); parseErr == nil {
				lastSeen = t
			}
		}

		var tags []string
		if len(a.Group) > 0 {
			tags = a.Group
		}

		endpoints = append(endpoints, edr.NormalizedEndpoint{
			ExternalID:   a.ID,
			Hostname:     a.Name,
			IP:           a.IP,
			OSFamily:     a.OS.Platform,
			OSVersion:    a.OS.Version,
			Status:       edr.NormalizeStatus("wazuh", a.Status),
			LastSeen:     lastSeen,
			AgentVersion: a.Version,
			Tags:         tags,
		})
	}

	return endpoints, total, nil
}

// ListAlerts fetches Wazuh alerts and normalizes them.
func (p *Provider) ListAlerts(limit, offset int) ([]edr.NormalizedAlert, int, error) {
	if limit <= 0 {
		limit = 500
	}
	alerts, total, err := p.client.ListAlerts(limit, offset)
	if err != nil {
		return nil, 0, err
	}

	var normalized []edr.NormalizedAlert
	for _, a := range alerts {
		ts := time.Now()
		if a.Timestamp != "" {
			if t, parseErr := time.Parse(time.RFC3339, a.Timestamp); parseErr == nil {
				ts = t
			}
		}

		var mitreIDs []string
		if a.Rule.MITRE != nil {
			mitreIDs = a.Rule.MITRE.ID
		}

		normalized = append(normalized, edr.NormalizedAlert{
			ExternalID:  a.ID,
			EndpointID:  a.Agent.ID,
			Timestamp:   ts,
			Severity:    edr.WazuhLevelToSeverity(a.Rule.Level),
			Title:       "[" + a.Rule.ID + "] " + a.Rule.Description,
			Description: a.Rule.Description,
			Category:    "behavior",
			MITREIDs:    mitreIDs,
			RawData: map[string]interface{}{
				"rule_id":    a.Rule.ID,
				"rule_level": a.Rule.Level,
				"agent_name": a.Agent.Name,
			},
		})
	}

	return normalized, total, nil
}

// ListVulnerabilities fetches and normalizes vulnerabilities for a Wazuh agent.
func (p *Provider) ListVulnerabilities(agentID string, limit, offset int) ([]edr.NormalizedVuln, int, error) {
	vulns, total, err := p.client.ListAgentVulns(agentID, limit, offset)
	if err != nil {
		return nil, 0, err
	}

	var normalized []edr.NormalizedVuln
	for _, v := range vulns {
		severity := strings.ToLower(v.Severity)
		if severity == "" {
			severity = "info"
		}
		normalized = append(normalized, edr.NormalizedVuln{
			EndpointID:  agentID,
			CVE:         v.CVE,
			PackageName: v.Name,
			Version:     v.Version,
			Severity:    severity,
			CVSS3Score:  v.CVSS3Score,
		})
	}

	return normalized, total, nil
}

func init() {
	edr.Register("wazuh", NewProvider)
}

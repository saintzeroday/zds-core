package nuclei

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/saintzeroday/zds-core/connector"
)

func init() {
	connector.Register("nuclei", NewNucleiConnector)
}

// NucleiConnector imports Nuclei scan results.
type NucleiConnector struct{}

// NewNucleiConnector creates a NucleiConnector.
func NewNucleiConnector(_ map[string]string) (connector.Connector, error) {
	return &NucleiConnector{}, nil
}

// Name returns the connector identifier.
func (n *NucleiConnector) Name() string { return "nuclei" }

// Type returns the connector category.
func (n *NucleiConnector) Type() connector.ConnectorType { return connector.TypeVulnScanner }

// ImportFile parses Nuclei JSONL output. Only "jsonl" format is supported.
func (n *NucleiConnector) ImportFile(data []byte, format string) ([]connector.NormalizedFinding, error) {
	switch strings.ToLower(format) {
	case "jsonl", "json":
		return parseJSONL(data)
	default:
		return nil, fmt.Errorf("unsupported nuclei format %q", format)
	}
}

// nucleiResult represents a single line of Nuclei JSONL output.
type nucleiResult struct {
	TemplateID       string     `json:"template-id"`
	Info             nucleiInfo `json:"info"`
	Host             string     `json:"host"`
	MatchedAt        string     `json:"matched-at"`
	Type             string     `json:"type"`
	IP               string     `json:"ip"`
	Port             string     `json:"port"`
	CurlCommand      string     `json:"curl-command"`
	MatcherName      string     `json:"matcher-name"`
	ExtractedResults []string   `json:"extracted-results"`
}

type nucleiInfo struct {
	Name           string                `json:"name"`
	Severity       string                `json:"severity"`
	Description    string                `json:"description"`
	Reference      []string              `json:"reference"`
	Remediation    string                `json:"remediation"`
	Classification *nucleiClassification `json:"classification"`
}

// nucleiClassification carries the CVE/CWE/CVSS data nuclei attaches to a match.
// cve-id and cwe-id are arrays (or null); cvss-score is a number.
type nucleiClassification struct {
	CVEID     []string `json:"cve-id"`
	CWEID     []string `json:"cwe-id"`
	CVSSScore float64  `json:"cvss-score"`
}

func parseJSONL(data []byte) ([]connector.NormalizedFinding, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)

	var findings []connector.NormalizedFinding
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		var result nucleiResult
		if err := json.Unmarshal(line, &result); err != nil {
			return nil, fmt.Errorf("parsing nuclei json line %d: %w", lineNum, err)
		}

		port := 0
		if result.Port != "" {
			fmt.Sscanf(result.Port, "%d", &port)
		}

		evidence := result.MatchedAt
		if result.MatcherName != "" {
			evidence += " [" + result.MatcherName + "]"
		}
		if len(result.ExtractedResults) > 0 {
			evidence += " " + strings.Join(result.ExtractedResults, ", ")
		}

		// Pull CVE / CWE / CVSS from the classification block when present so
		// nuclei's CVE-template matches keep their CVE association (needed for
		// correlation, KEV matching, and CSAF export).
		var cveID, cweID string
		var cvss float64
		if c := result.Info.Classification; c != nil {
			if len(c.CVEID) > 0 {
				cveID = strings.ToUpper(c.CVEID[0])
			}
			if len(c.CWEID) > 0 {
				cweID = c.CWEID[0]
			}
			cvss = c.CVSSScore
		}

		f := connector.NormalizedFinding{
			SourceTool:  "nuclei",
			SourceID:    result.TemplateID,
			Title:       result.Info.Name,
			Description: result.Info.Description,
			Severity:    mapNucleiSeverity(result.Info.Severity),
			CVEID:       cveID,
			CWEID:       cweID,
			CVSSScore:   cvss,
			HostIP:      result.IP,
			Hostname:    result.Host,
			Port:        port,
			Protocol:    result.Type,
			Evidence:    evidence,
			Remediation: result.Info.Remediation,
			References:  result.Info.Reference,
			RawOutput:   result.CurlCommand,
		}

		findings = append(findings, f)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scanning nuclei jsonl: %w", err)
	}

	return findings, nil
}

func mapNucleiSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

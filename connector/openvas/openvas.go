package openvas

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"

	"github.com/saintzeroday/zds-core/connector"
)

func init() {
	connector.Register("openvas", NewOpenVASConnector)
}

// OpenVASConnector imports OpenVAS scan results.
type OpenVASConnector struct{}

// NewOpenVASConnector creates an OpenVASConnector.
func NewOpenVASConnector(_ map[string]string) (connector.Connector, error) {
	return &OpenVASConnector{}, nil
}

// Name returns the connector identifier.
func (o *OpenVASConnector) Name() string { return "openvas" }

// Type returns the connector category.
func (o *OpenVASConnector) Type() connector.ConnectorType { return connector.TypeVulnScanner }

// ImportFile parses OpenVAS XML report. Only "xml" format is supported.
func (o *OpenVASConnector) ImportFile(data []byte, format string) ([]connector.NormalizedFinding, error) {
	switch strings.ToLower(format) {
	case "xml":
		return parseXML(data)
	default:
		return nil, fmt.Errorf("unsupported openvas format %q", format)
	}
}

// XML structures for OpenVAS report.

type openVASReport struct {
	XMLName xml.Name       `xml:"report"`
	Results openVASResults `xml:"results"`
}

type openVASResults struct {
	Results []openVASResult `xml:"result"`
}

type openVASResult struct {
	Name        string     `xml:"name"`
	Host        string     `xml:"host"`
	Port        string     `xml:"port"` // format "443/tcp"
	Threat      string     `xml:"threat"`
	Severity    string     `xml:"severity"`
	Description string     `xml:"description"`
	NVT         openVASNVT `xml:"nvt"`
}

type openVASNVT struct {
	OID      string `xml:"oid,attr"`
	CVSSBase string `xml:"cvss_base"`
	CVE      string `xml:"cve"`
}

func parseXML(data []byte) ([]connector.NormalizedFinding, error) {
	var report openVASReport
	if err := xml.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parsing openvas xml: %w", err)
	}

	var findings []connector.NormalizedFinding
	for _, r := range report.Results.Results {
		port, protocol := parsePort(r.Port)

		cvssScore := 0.0
		if r.Severity != "" {
			cvssScore, _ = strconv.ParseFloat(r.Severity, 64)
		}
		if cvssScore == 0 && r.NVT.CVSSBase != "" {
			cvssScore, _ = strconv.ParseFloat(r.NVT.CVSSBase, 64)
		}

		cve := r.NVT.CVE
		if cve == "NOCVE" {
			cve = ""
		}

		f := connector.NormalizedFinding{
			SourceTool:  "openvas",
			SourceID:    r.NVT.OID,
			Title:       r.Name,
			Description: r.Description,
			Severity:    mapOpenVASThreat(r.Threat),
			CVEID:       cve,
			CVSSScore:   cvssScore,
			HostIP:      r.Host,
			Port:        port,
			Protocol:    protocol,
		}

		findings = append(findings, f)
	}

	return findings, nil
}

// parsePort splits "443/tcp" into port number and protocol.
func parsePort(s string) (int, string) {
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return 0, ""
	}
	port, _ := strconv.Atoi(parts[0])
	return port, strings.ToLower(parts[1])
}

// mapOpenVASThreat maps OpenVAS threat levels to normalized severity.
func mapOpenVASThreat(threat string) string {
	switch strings.ToLower(strings.TrimSpace(threat)) {
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	case "log", "debug":
		return "info"
	default:
		return "info"
	}
}

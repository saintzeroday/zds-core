package nessus

import (
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/saintzeroday/zds-core/connector"
)

func init() {
	connector.Register("nessus", NewNessusConnector)
}

// NessusConnector imports Nessus scan results.
type NessusConnector struct{}

// NewNessusConnector creates a NessusConnector.
func NewNessusConnector(_ map[string]string) (connector.Connector, error) {
	return &NessusConnector{}, nil
}

// Name returns the connector identifier.
func (n *NessusConnector) Name() string { return "nessus" }

// Type returns the connector category.
func (n *NessusConnector) Type() connector.ConnectorType { return connector.TypeVulnScanner }

// ImportFile parses Nessus output in "csv" or "xml" format.
func (n *NessusConnector) ImportFile(data []byte, format string) ([]connector.NormalizedFinding, error) {
	switch strings.ToLower(format) {
	case "csv":
		return parseCSV(data)
	case "xml":
		return parseXML(data)
	default:
		return nil, fmt.Errorf("unsupported nessus format %q", format)
	}
}

// parseCSV parses Nessus CSV export.
func parseCSV(data []byte) ([]connector.NormalizedFinding, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.LazyQuotes = true

	header, err := r.Read()
	if err != nil {
		if err == io.EOF {
			return nil, nil
		}
		return nil, fmt.Errorf("reading csv header: %w", err)
	}

	idx := map[string]int{}
	for i, col := range header {
		idx[col] = i
	}

	var findings []connector.NormalizedFinding
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading csv row: %w", err)
		}

		f := connector.NormalizedFinding{
			SourceTool: "nessus",
		}

		f.SourceID = colVal(row, idx, "Plugin ID")
		f.CVEID = colVal(row, idx, "CVE")
		f.Title = colVal(row, idx, "Name")
		f.Description = colVal(row, idx, "Description")
		f.Evidence = colVal(row, idx, "Plugin Output")
		f.Remediation = colVal(row, idx, "Solution")
		f.HostIP = colVal(row, idx, "Host")
		f.Protocol = strings.ToLower(colVal(row, idx, "Protocol"))
		f.RawOutput = colVal(row, idx, "Synopsis")

		if score := colVal(row, idx, "CVSS v3.0 Base Score"); score != "" {
			f.CVSSScore, _ = strconv.ParseFloat(score, 64)
		}

		if port := colVal(row, idx, "Port"); port != "" {
			f.Port, _ = strconv.Atoi(port)
		}

		f.Severity = mapNessusRisk(colVal(row, idx, "Risk"))

		findings = append(findings, f)
	}

	return findings, nil
}

func colVal(row []string, idx map[string]int, col string) string {
	i, ok := idx[col]
	if !ok || i >= len(row) {
		return ""
	}
	return row[i]
}

// mapNessusRisk maps Nessus Risk values to normalized severity.
func mapNessusRisk(risk string) string {
	switch strings.ToLower(strings.TrimSpace(risk)) {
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

// XML structures for .nessus format.

type nessusClientDataV2 struct {
	XMLName xml.Name     `xml:"NessusClientData_v2"`
	Report  nessusReport `xml:"Report"`
}

type nessusReport struct {
	ReportHosts []nessusReportHost `xml:"ReportHost"`
}

type nessusReportHost struct {
	Name        string             `xml:"name,attr"`
	Properties  []nessusHostProp   `xml:"HostProperties>tag"`
	ReportItems []nessusReportItem `xml:"ReportItem"`
}

type nessusHostProp struct {
	Name  string `xml:"name,attr"`
	Value string `xml:",chardata"`
}

type nessusReportItem struct {
	Port         int    `xml:"port,attr"`
	SvcName      string `xml:"svc_name,attr"`
	Protocol     string `xml:"protocol,attr"`
	Severity     int    `xml:"severity,attr"`
	PluginID     string `xml:"pluginID,attr"`
	PluginName   string `xml:"pluginName,attr"`
	Description  string `xml:"description"`
	Solution     string `xml:"solution"`
	Synopsis     string `xml:"synopsis"`
	PluginOutput string `xml:"plugin_output"`
	CVE          string `xml:"cve"`
	CVSS3Base    string `xml:"cvss3_base_score"`
	CWE          string `xml:"cwe"`
}

// parseXML parses .nessus XML format.
func parseXML(data []byte) ([]connector.NormalizedFinding, error) {
	var doc nessusClientDataV2
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parsing nessus xml: %w", err)
	}

	var findings []connector.NormalizedFinding
	for _, host := range doc.Report.ReportHosts {
		hostIP := host.Name
		hostname := ""
		for _, prop := range host.Properties {
			if prop.Name == "host-ip" {
				hostIP = prop.Value
			}
			if prop.Name == "hostname" {
				hostname = prop.Value
			}
		}

		for _, item := range host.ReportItems {
			f := connector.NormalizedFinding{
				SourceTool:  "nessus",
				SourceID:    item.PluginID,
				Title:       item.PluginName,
				Description: item.Description,
				Severity:    mapNessusSeverityInt(item.Severity),
				CVEID:       item.CVE,
				CWEID:       item.CWE,
				HostIP:      hostIP,
				Hostname:    hostname,
				Port:        item.Port,
				Protocol:    strings.ToLower(item.Protocol),
				Service:     item.SvcName,
				Evidence:    item.PluginOutput,
				Remediation: item.Solution,
				RawOutput:   item.Synopsis,
			}

			if item.CVSS3Base != "" {
				f.CVSSScore, _ = strconv.ParseFloat(item.CVSS3Base, 64)
			}

			findings = append(findings, f)
		}
	}

	return findings, nil
}

// mapNessusSeverityInt maps Nessus numeric severity (0-4) to string.
func mapNessusSeverityInt(sev int) string {
	switch sev {
	case 4:
		return "critical"
	case 3:
		return "high"
	case 2:
		return "medium"
	case 1:
		return "low"
	default:
		return "info"
	}
}

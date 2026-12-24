package nessus

import (
	"fmt"
	"testing"
)

const sampleCSV = `"Plugin ID","CVE","CVSS v3.0 Base Score","Risk","Host","Protocol","Port","Name","Synopsis","Description","Solution","Plugin Output"
"11219","CVE-2021-44228","10.0","Critical","192.168.1.10","tcp","443","Apache Log4j RCE","Remote code execution","Log4j before 2.15.0 allows RCE via JNDI","Upgrade to Log4j 2.17.1","Vulnerable version detected"
"10287","","","None","192.168.1.10","tcp","80","HTTP Server Type","Web server detected","A web server is running on this port","n/a","Apache/2.4.51"
"42873","CVE-2022-22965","9.8","High","10.0.0.5","tcp","8080","Spring4Shell","Remote code execution in Spring","Spring Framework RCE via data binding","Upgrade Spring Framework","Vulnerable version found"
`

const sampleXML = `<?xml version="1.0" ?>
<NessusClientData_v2>
  <Report name="Test Scan">
    <ReportHost name="192.168.1.10">
      <HostProperties>
        <tag name="host-ip">192.168.1.10</tag>
        <tag name="hostname">web-server-01</tag>
      </HostProperties>
      <ReportItem port="443" svc_name="https" protocol="tcp" severity="4" pluginID="11219" pluginName="Apache Log4j RCE">
        <description>Log4j before 2.15.0 allows RCE</description>
        <solution>Upgrade to Log4j 2.17.1</solution>
        <synopsis>Remote code execution</synopsis>
        <plugin_output>Vulnerable version detected</plugin_output>
        <cve>CVE-2021-44228</cve>
        <cvss3_base_score>10.0</cvss3_base_score>
        <cwe>CWE-502</cwe>
      </ReportItem>
      <ReportItem port="80" svc_name="http" protocol="tcp" severity="0" pluginID="10287" pluginName="HTTP Server Type">
        <description>A web server is running</description>
        <solution>n/a</solution>
        <synopsis>Web server detected</synopsis>
        <plugin_output>Apache/2.4.51</plugin_output>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`

func TestParseCSV(t *testing.T) {
	c := &NessusConnector{}
	findings, err := c.ImportFile([]byte(sampleCSV), "csv")
	if err != nil {
		t.Fatalf("ImportFile(csv) error: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("ImportFile(csv) returned %d findings, want 3", len(findings))
	}

	tests := []struct {
		name     string
		idx      int
		wantID   string
		wantSev  string
		wantCVE  string
		wantPort int
		wantIP   string
	}{
		{"log4j", 0, "11219", "critical", "CVE-2021-44228", 443, "192.168.1.10"},
		{"http info", 1, "10287", "info", "", 80, "192.168.1.10"},
		{"spring4shell", 2, "42873", "high", "CVE-2022-22965", 8080, "10.0.0.5"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := findings[tt.idx]
			if f.SourceID != tt.wantID {
				t.Errorf("SourceID = %q, want %q", f.SourceID, tt.wantID)
			}
			if f.Severity != tt.wantSev {
				t.Errorf("Severity = %q, want %q", f.Severity, tt.wantSev)
			}
			if f.CVEID != tt.wantCVE {
				t.Errorf("CVEID = %q, want %q", f.CVEID, tt.wantCVE)
			}
			if f.Port != tt.wantPort {
				t.Errorf("Port = %d, want %d", f.Port, tt.wantPort)
			}
			if f.HostIP != tt.wantIP {
				t.Errorf("HostIP = %q, want %q", f.HostIP, tt.wantIP)
			}
			if f.SourceTool != "nessus" {
				t.Errorf("SourceTool = %q, want %q", f.SourceTool, "nessus")
			}
		})
	}
}

func TestParseXML(t *testing.T) {
	c := &NessusConnector{}
	findings, err := c.ImportFile([]byte(sampleXML), "xml")
	if err != nil {
		t.Fatalf("ImportFile(xml) error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("ImportFile(xml) returned %d findings, want 2", len(findings))
	}

	f := findings[0]
	if f.Severity != "critical" {
		t.Errorf("findings[0].Severity = %q, want %q", f.Severity, "critical")
	}
	if f.CVEID != "CVE-2021-44228" {
		t.Errorf("findings[0].CVEID = %q, want %q", f.CVEID, "CVE-2021-44228")
	}
	if f.CWEID != "CWE-502" {
		t.Errorf("findings[0].CWEID = %q, want %q", f.CWEID, "CWE-502")
	}
	if f.Hostname != "web-server-01" {
		t.Errorf("findings[0].Hostname = %q, want %q", f.Hostname, "web-server-01")
	}
	if f.CVSSScore != 10.0 {
		t.Errorf("findings[0].CVSSScore = %f, want 10.0", f.CVSSScore)
	}
	if f.Port != 443 {
		t.Errorf("findings[0].Port = %d, want 443", f.Port)
	}

	f1 := findings[1]
	if f1.Severity != "info" {
		t.Errorf("findings[1].Severity = %q, want %q", f1.Severity, "info")
	}
}

func TestSeverityMapping(t *testing.T) {
	tests := []struct {
		risk string
		want string
	}{
		{"Critical", "critical"},
		{"High", "high"},
		{"Medium", "medium"},
		{"Low", "low"},
		{"None", "info"},
		{"", "info"},
	}

	for _, tt := range tests {
		t.Run(tt.risk, func(t *testing.T) {
			got := mapNessusRisk(tt.risk)
			if got != tt.want {
				t.Errorf("mapNessusRisk(%q) = %q, want %q", tt.risk, got, tt.want)
			}
		})
	}

	intTests := []struct {
		sev  int
		want string
	}{
		{4, "critical"},
		{3, "high"},
		{2, "medium"},
		{1, "low"},
		{0, "info"},
	}

	for _, tt := range intTests {
		t.Run(fmt.Sprintf("severity_%d", tt.sev), func(t *testing.T) {
			got := mapNessusSeverityInt(tt.sev)
			if got != tt.want {
				t.Errorf("mapNessusSeverityInt(%d) = %q, want %q", tt.sev, got, tt.want)
			}
		})
	}
}

func TestEmptyInput(t *testing.T) {
	c := &NessusConnector{}

	tests := []struct {
		name   string
		format string
	}{
		{"empty csv", "csv"},
		{"empty xml", "xml"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := c.ImportFile([]byte(""), tt.format)
			if tt.format == "csv" {
				// Empty CSV returns nil findings, no error.
				if err != nil {
					t.Errorf("ImportFile(%q) error: %v", tt.format, err)
				}
				if len(findings) != 0 {
					t.Errorf("ImportFile(%q) returned %d findings, want 0", tt.format, len(findings))
				}
			}
			// Empty XML will error on parse, which is expected.
		})
	}
}

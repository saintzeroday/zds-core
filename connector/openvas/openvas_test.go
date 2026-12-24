package openvas

import (
	"testing"
)

const sampleXML = `<?xml version="1.0"?>
<report>
  <results>
    <result>
      <name>Apache Log4j RCE (CVE-2021-44228)</name>
      <host>192.168.1.10</host>
      <port>443/tcp</port>
      <threat>High</threat>
      <severity>10.0</severity>
      <description>Log4j before 2.15.0 allows remote code execution</description>
      <nvt oid="1.3.6.1.4.1.25623.1.0.117000">
        <cvss_base>10.0</cvss_base>
        <cve>CVE-2021-44228</cve>
      </nvt>
    </result>
    <result>
      <name>SSH Weak Key Exchange Algorithms</name>
      <host>10.0.0.5</host>
      <port>22/tcp</port>
      <threat>Medium</threat>
      <severity>5.3</severity>
      <description>The SSH server supports weak key exchange algorithms</description>
      <nvt oid="1.3.6.1.4.1.25623.1.0.150000">
        <cvss_base>5.3</cvss_base>
        <cve>NOCVE</cve>
      </nvt>
    </result>
    <result>
      <name>OS Detection</name>
      <host>10.0.0.5</host>
      <port>0/tcp</port>
      <threat>Log</threat>
      <severity>0.0</severity>
      <description>Operating system detected: Linux</description>
      <nvt oid="1.3.6.1.4.1.25623.1.0.100000">
        <cvss_base>0.0</cvss_base>
        <cve>NOCVE</cve>
      </nvt>
    </result>
  </results>
</report>`

func TestParseXML(t *testing.T) {
	c := &OpenVASConnector{}
	findings, err := c.ImportFile([]byte(sampleXML), "xml")
	if err != nil {
		t.Fatalf("ImportFile(xml) error: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("ImportFile(xml) returned %d findings, want 3", len(findings))
	}

	tests := []struct {
		name     string
		idx      int
		wantOID  string
		wantSev  string
		wantCVE  string
		wantPort int
		wantIP   string
		wantCVSS float64
	}{
		{"log4j", 0, "1.3.6.1.4.1.25623.1.0.117000", "high", "CVE-2021-44228", 443, "192.168.1.10", 10.0},
		{"ssh weak kex", 1, "1.3.6.1.4.1.25623.1.0.150000", "medium", "", 22, "10.0.0.5", 5.3},
		{"os detect", 2, "1.3.6.1.4.1.25623.1.0.100000", "info", "", 0, "10.0.0.5", 0.0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := findings[tt.idx]
			if f.SourceID != tt.wantOID {
				t.Errorf("SourceID = %q, want %q", f.SourceID, tt.wantOID)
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
			if f.CVSSScore != tt.wantCVSS {
				t.Errorf("CVSSScore = %f, want %f", f.CVSSScore, tt.wantCVSS)
			}
			if f.SourceTool != "openvas" {
				t.Errorf("SourceTool = %q, want %q", f.SourceTool, "openvas")
			}
		})
	}
}

func TestEmptyInput(t *testing.T) {
	c := &OpenVASConnector{}
	findings, err := c.ImportFile([]byte(""), "xml")
	// Empty XML will fail to parse, which is expected behavior.
	if err == nil {
		t.Log("empty xml did not error (acceptable)")
	}
	if findings != nil && len(findings) != 0 {
		t.Errorf("ImportFile(empty) returned %d findings, want 0", len(findings))
	}
}

package nuclei

import (
	"testing"
)

const sampleJSONL = `{"template-id":"CVE-2021-44228","info":{"name":"Apache Log4j RCE","severity":"critical","description":"Log4j RCE via JNDI lookup","reference":["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]},"host":"https://192.168.1.10:8080","matched-at":"https://192.168.1.10:8080/api","type":"http","ip":"192.168.1.10","port":"8080","curl-command":"curl -X GET https://192.168.1.10:8080/api","matcher-name":"log4j-rce","extracted-results":["jndi:ldap"]}
{"template-id":"tech-detect","info":{"name":"Nginx Version Detected","severity":"info","description":"Nginx web server detected","reference":[]},"host":"https://10.0.0.1","matched-at":"https://10.0.0.1","type":"http","ip":"10.0.0.1","port":"443","curl-command":"curl https://10.0.0.1","matcher-name":"nginx","extracted-results":["nginx/1.21.6"]}
{"template-id":"CVE-2022-22965","info":{"name":"Spring4Shell RCE","severity":"high","description":"Spring Framework RCE","reference":["https://nvd.nist.gov/vuln/detail/CVE-2022-22965","https://spring.io/blog"]},"host":"http://10.0.0.5:8080","matched-at":"http://10.0.0.5:8080/app","type":"http","ip":"10.0.0.5","port":"8080","curl-command":"curl http://10.0.0.5:8080/app","matcher-name":"","extracted-results":[]}
`

func TestParseJSONL(t *testing.T) {
	c := &NucleiConnector{}
	findings, err := c.ImportFile([]byte(sampleJSONL), "jsonl")
	if err != nil {
		t.Fatalf("ImportFile(jsonl) error: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("ImportFile(jsonl) returned %d findings, want 3", len(findings))
	}

	tests := []struct {
		name     string
		idx      int
		wantID   string
		wantSev  string
		wantIP   string
		wantPort int
		wantRefs int
	}{
		{"log4j", 0, "CVE-2021-44228", "critical", "192.168.1.10", 8080, 1},
		{"nginx", 1, "tech-detect", "info", "10.0.0.1", 443, 0},
		{"spring4shell", 2, "CVE-2022-22965", "high", "10.0.0.5", 8080, 2},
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
			if f.HostIP != tt.wantIP {
				t.Errorf("HostIP = %q, want %q", f.HostIP, tt.wantIP)
			}
			if f.Port != tt.wantPort {
				t.Errorf("Port = %d, want %d", f.Port, tt.wantPort)
			}
			if len(f.References) != tt.wantRefs {
				t.Errorf("len(References) = %d, want %d", len(f.References), tt.wantRefs)
			}
			if f.SourceTool != "nuclei" {
				t.Errorf("SourceTool = %q, want %q", f.SourceTool, "nuclei")
			}
		})
	}
}

func TestEmptyInput(t *testing.T) {
	c := &NucleiConnector{}
	findings, err := c.ImportFile([]byte(""), "jsonl")
	if err != nil {
		t.Errorf("ImportFile(empty) error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("ImportFile(empty) returned %d findings, want 0", len(findings))
	}
}

// TestParseJSONL_CVEClassification verifies CVE/CWE/CVSS/remediation are pulled
// from the nuclei classification block (regression: they were silently dropped).
func TestParseJSONL_CVEClassification(t *testing.T) {
	line := `{"template-id":"CVE-2021-44228","info":{"name":"Log4Shell","severity":"critical","remediation":"Upgrade log4j","classification":{"cve-id":["CVE-2021-44228"],"cwe-id":["cwe-502"],"cvss-score":10.0}},"type":"http","host":"h","ip":"1.2.3.4","port":"8080"}`
	findings, err := parseJSONL([]byte(line))
	if err != nil {
		t.Fatalf("parseJSONL() error = %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("parseJSONL() = %d findings, want 1", len(findings))
	}
	f := findings[0]
	if f.CVEID != "CVE-2021-44228" {
		t.Errorf("CVEID = %q, want CVE-2021-44228", f.CVEID)
	}
	if f.CWEID != "cwe-502" {
		t.Errorf("CWEID = %q, want cwe-502", f.CWEID)
	}
	if f.CVSSScore != 10.0 {
		t.Errorf("CVSSScore = %v, want 10.0", f.CVSSScore)
	}
	if f.Remediation != "Upgrade log4j" {
		t.Errorf("Remediation = %q, want 'Upgrade log4j'", f.Remediation)
	}
}

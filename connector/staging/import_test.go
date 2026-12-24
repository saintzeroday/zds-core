package staging

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/connector"
	"github.com/saintzeroday/zds-core/connector/networkassurance"
)

const xmlFixture = `<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><hostnames><hostname name="synthetic.local"/></hostnames><ports><port portid="443" protocol="tcp"><state state="open"/><service name="https" product="fixture" version="1"/></port><port portid="80" protocol="tcp"><state state="closed"/><service name="http"/></port></ports></host></nmaprun>`

func get(t *testing.T, name string) connector.Connector {
	t.Helper()
	c, err := connector.Get(name, map[string]string{"host_ip": "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func reportFixture(t *testing.T) []byte {
	t.Helper()
	r := networkassurance.Report{Schema: networkassurance.Schema, Engine: networkassurance.Engine, Identity: networkassurance.Identity{Customer: "synthetic", Asset: "fixture"}, Platform: "synthetic", GeneratedAt: time.Date(2026, 9, 24, 0, 0, 0, 0, time.UTC), ConfigSHA256: strings.Repeat("a", 64), Coverage: networkassurance.Coverage{InputLines: 1, RecognizedLines: 1, Failed: 1}, Limitations: []string{"synthetic fixture only"}, Checks: []networkassurance.Check{{ID: "CONFIG-1", Scope: "global", Title: "Unencrypted fixture setting", Status: "fail", Severity: "high", Evidence: "Explicit synthetic setting", Lines: []int{1}, Remediation: "Disable fixture setting", Reference: "", Fingerprint: strings.Repeat("b", 64)}}}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestStagingImportsDeterministic(t *testing.T) {
	for _, tc := range []struct {
		name, format string
		data         []byte
	}{{NmapName, "xml", []byte(xmlFixture)}, {NetworkAssuranceName, "json", reportFixture(t)}} {
		t.Run(tc.name, func(t *testing.T) {
			c := get(t, tc.name)
			if c.Name() != tc.name || c.Type() != connector.TypeNetwork {
				t.Fatal("registry mismatch")
			}
			a, err := c.ImportFile(tc.data, tc.format)
			if err != nil {
				t.Fatal(err)
			}
			b, err := c.ImportFile(tc.data, tc.format)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(a, b) || len(a) != 1 {
				t.Fatalf("nondeterministic or wrong count: %d", len(a))
			}
			f := a[0]
			if f.HostIP != "127.0.0.1" || f.SourceTool != tc.name || len(f.SourceID) != 64 || f.Evidence == "" || f.RawOutput != "" {
				t.Fatal("normalized provenance missing or raw input retained")
			}
			if tc.name == NmapName && (f.Port != 443 || f.Protocol != "tcp" || f.Severity != "info") {
				t.Fatal("wrong port mapping")
			}
		})
	}
}

func TestStagingFactoryScope(t *testing.T) {
	for _, name := range []string{NmapName, NetworkAssuranceName} {
		for _, tc := range []struct {
			name   string
			config map[string]string
		}{
			{"missing", nil}, {"hostname", map[string]string{"host_ip": "localhost"}}, {"zone", map[string]string{"host_ip": "fe80::1%lo"}}, {"unspecified", map[string]string{"host_ip": "0.0.0.0"}}, {"multicast", map[string]string{"host_ip": "224.0.0.1"}}, {"unknown_config", map[string]string{"host_ip": "127.0.0.1", "command": "nmap"}},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				if _, err := connector.Get(name, tc.config); !errors.Is(err, ErrScope) {
					t.Fatal("expected scope denial")
				}
			})
		}
	}
}

func TestStagingNmapBoundaries(t *testing.T) {
	c := get(t, NmapName)
	for _, tc := range []struct {
		name, data, format string
		want               error
	}{
		{"wrong_host", strings.ReplaceAll(xmlFixture, "127.0.0.1", "192.0.2.1"), "xml", ErrScope},
		{"down_wrong_host", strings.ReplaceAll(strings.ReplaceAll(xmlFixture, `state="up"`, `state="down"`), "127.0.0.1", "192.0.2.1"), "xml", ErrScope},
		{"dtd", `<!DOCTYPE nmaprun SYSTEM "file:///synthetic-secret">` + xmlFixture, "xml", ErrInvalid},
		{"entity", `<!DOCTYPE nmaprun [<!ENTITY fixture "private">]>` + xmlFixture, "xml", ErrInvalid},
		{"malformed", "<nmaprun>", "xml", ErrInvalid},
		{"trailing", xmlFixture + "private", "xml", ErrInvalid},
		{"second_document", xmlFixture + "<nmaprun/>", "xml", ErrInvalid},
		{"duplicate_attribute", strings.Replace(xmlFixture, `portid="443"`, `portid="443" portid="22"`, 1), "xml", ErrInvalid},
		{"invalid_port", strings.Replace(xmlFixture, `portid="443"`, `portid="443private"`, 1), "xml", ErrInvalid},
		{"large_port", strings.Replace(xmlFixture, `portid="443"`, `portid="65536"`, 1), "xml", ErrInvalid},
		{"protocol", strings.Replace(xmlFixture, `protocol="tcp"`, `protocol="other"`, 1), "xml", ErrInvalid},
		{"namespace", strings.Replace(xmlFixture, "<nmaprun>", `<nmaprun xmlns="private">`, 1), "xml", ErrInvalid},
		{"wrong_parent", `<nmaprun><ports><port portid="443" protocol="tcp"/></ports></nmaprun>`, "xml", ErrInvalid},
		{"missing_address", strings.Replace(xmlFixture, `<address addr="127.0.0.1" addrtype="ipv4"/>`, "", 1), "xml", ErrInvalid},
		{"duplicate_status", strings.Replace(xmlFixture, `<status state="up"/>`, `<status state="up"/><status state="down"/>`, 1), "xml", ErrInvalid},
		{"duplicate_port_state", strings.Replace(xmlFixture, `<state state="open"/>`, `<state state="open"/><state state="closed"/>`, 1), "xml", ErrInvalid},
		{"missing_port_state", strings.Replace(xmlFixture, `<state state="open"/>`, "", 1), "xml", ErrInvalid},
		{"unknown_port_state", strings.Replace(xmlFixture, `<state state="open"/>`, `<state state="private"/>`, 1), "xml", ErrInvalid},
		{"oversize", strings.Repeat("x", MaxBytes+1), "xml", ErrLimit},
		{"format", xmlFixture, "json", ErrFormat},
		{"empty", "", "xml", ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.ImportFile([]byte(tc.data), tc.format)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), "private") {
				t.Fatal("input leaked into error")
			}
		})
	}
}

func TestStagingNmapLimitsAndDuplicate(t *testing.T) {
	c := get(t, NmapName)
	host := strings.TrimSuffix(strings.TrimPrefix(xmlFixture, "<nmaprun>"), "</nmaprun>")
	for _, tc := range []struct {
		name, data string
		want       error
	}{
		{"hosts", "<nmaprun>" + strings.Repeat(`<host><status state="down"/><address addr="127.0.0.1" addrtype="ipv4"/></host>`, MaxHosts+1) + "</nmaprun>", ErrLimit},
		{"ports", `<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports>` + strings.Repeat(`<port portid="443" protocol="tcp"><state state="open"/></port>`, MaxFindings+1) + `</ports></host></nmaprun>`, ErrLimit},
		{"duplicate", "<nmaprun>" + host + host + "</nmaprun>", ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := c.ImportFile([]byte(tc.data), "xml"); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
}

func TestStagingNetworkAssuranceBoundaries(t *testing.T) {
	c := get(t, NetworkAssuranceName)
	raw := string(reportFixture(t))
	for _, tc := range []struct {
		name, data, format string
		want               error
	}{
		{"malformed", "{", "json", ErrInvalid}, {"format", raw, "xml", ErrFormat}, {"oversize", strings.Repeat("x", MaxBytes+1), "json", ErrLimit}, {"duplicate_member", strings.Replace(raw, `"engine":`, `"engine":"0.4.0","engine":`, 1), "json", ErrInvalid}, {"unknown_member", strings.Replace(raw, `"schema":`, `"command":"private","schema":`, 1), "json", ErrInvalid}, {"invalid_severity", strings.Replace(raw, `"high"`, `"urgent"`, 1), "json", ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.ImportFile([]byte(tc.data), tc.format)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), "private") {
				t.Fatal("input leaked into error")
			}
		})
	}
	changed := strings.Replace(strings.Replace(raw, `"customer":"synthetic"`, `"customer":"other"`, 1), `"asset":"fixture"`, `"asset":"untrusted"`, 1)
	a, err := c.ImportFile([]byte(raw), "json")
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.ImportFile([]byte(changed), "json")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("report labels altered trusted destination or identity")
	}
}

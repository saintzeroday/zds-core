// Package staging adapts two existing pure import parsers to Core's connector
// registry. Parsing grants no runtime authority: the staging host owns identity,
// privacy, audit, persistence, health and evidence custody. These adapters never
// read files, execute scanners or make network requests.
package staging

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/saintzeroday/zds-core/connector"
	"github.com/saintzeroday/zds-core/connector/networkassurance"
	"github.com/saintzeroday/zds-core/scanner"
)

const (
	NmapName             = "staging-nmap"
	NetworkAssuranceName = "staging-network-assurance"
	MaxBytes             = 1 << 20
	MaxHosts             = 128
	MaxFindings          = 256
)

// Safe error categories contain no imported content.
var (
	ErrInvalid = errors.New("invalid staged connector input")
	ErrScope   = errors.New("staged connector scope denied")
	ErrLimit   = errors.New("staged connector limit exceeded")
	ErrFormat  = errors.New("unsupported staged connector format")
)

type importer struct{ name, host string }

func init() {
	for _, name := range []string{NmapName, NetworkAssuranceName} {
		connector.Register(name, func(config map[string]string) (connector.Connector, error) {
			if len(config) != 1 {
				return nil, ErrScope
			}
			ip, err := netip.ParseAddr(config["host_ip"])
			if err != nil || ip.Zone() != "" || ip.String() != config["host_ip"] || ip.IsUnspecified() || ip.IsMulticast() {
				return nil, ErrScope
			}
			return &importer{name: name, host: ip.String()}, nil
		})
	}
}

func (i *importer) Name() string                  { return i.name }
func (i *importer) Type() connector.ConnectorType { return connector.TypeNetwork }

func (i *importer) ImportFile(data []byte, format string) ([]connector.NormalizedFinding, error) {
	if len(data) > MaxBytes {
		return nil, ErrLimit
	}
	if len(data) == 0 || !utf8.Valid(data) {
		return nil, ErrInvalid
	}
	var out []connector.NormalizedFinding
	var err error
	switch i.name {
	case NmapName:
		if format != "xml" {
			return nil, ErrFormat
		}
		out, err = i.nmap(data)
	case NetworkAssuranceName:
		if format != "json" {
			return nil, ErrFormat
		}
		out, err = i.networkAssurance(data)
	default:
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	if len(out) > MaxFindings {
		return nil, ErrLimit
	}
	sort.Slice(out, func(a, b int) bool { return out[a].SourceID < out[b].SourceID })
	for n := 1; n < len(out); n++ {
		if out[n-1].SourceID == out[n].SourceID {
			return nil, ErrInvalid
		}
	}
	return out, nil
}

func (i *importer) nmap(data []byte) ([]connector.NormalizedFinding, error) {
	if err := checkXML(data, i.host); err != nil {
		return nil, err
	}
	results, err := scanner.ParseServiceXML(data, "staging-import")
	if err != nil {
		return nil, ErrInvalid
	}
	out := make([]connector.NormalizedFinding, 0)
	for _, result := range results {
		if result.Asset.IPAddress != i.host {
			return nil, ErrScope
		}
		for _, f := range result.Findings {
			binding, _ := json.Marshal([]string{i.name, i.host, strconv.Itoa(f.Port), f.Protocol})
			out = append(out, connector.NormalizedFinding{SourceTool: i.name, SourceID: networkassurance.Hash(binding), Title: f.Title, Severity: f.Severity, HostIP: i.host, Hostname: result.Asset.Hostname, Port: f.Port, Protocol: f.Protocol, Service: f.Service, Evidence: f.Evidence})
			if len(out) > MaxFindings {
				return nil, ErrLimit
			}
		}
	}
	return out, nil
}

func (i *importer) networkAssurance(data []byte) ([]connector.NormalizedFinding, error) {
	r, err := networkassurance.Parse(data)
	if err != nil {
		return nil, ErrInvalid
	}
	// The report's customer/asset labels are untrusted and do not choose tenant,
	// asset or destination. The host pin comes only from the trusted factory.
	findings := networkassurance.Findings(r, 0, 0)
	if len(findings) > MaxFindings {
		return nil, ErrLimit
	}
	out := make([]connector.NormalizedFinding, 0, len(findings))
	for _, check := range r.Checks {
		if check.Status != "fail" {
			continue
		}
		f := findings[len(out)]
		refs := make([]string, 0, len(check.References)+1)
		seen := map[string]bool{}
		for _, ref := range append([]networkassurance.Reference{{URL: check.Reference}}, check.References...) {
			if ref.URL != "" && !seen[ref.URL] {
				refs = append(refs, ref.URL)
				seen[ref.URL] = true
			}
		}
		sort.Strings(refs)
		out = append(out, connector.NormalizedFinding{SourceTool: i.name, SourceID: f.FingerprintHash, Title: f.Title, Severity: f.Severity, HostIP: i.host, Service: "configuration-check", Evidence: f.Evidence, Remediation: check.Remediation, References: refs})
	}
	return out, nil
}

// checkXML bounds work before the existing service parser. DTDs, directives,
// namespaces, duplicate attributes, multiple documents and trailing content are
// rejected. Validate every address, including down hosts, before scope filtering.
func checkXML(data []byte, host string) error {
	d := xml.NewDecoder(bytes.NewReader(data))
	depth, roots, hosts, ports, tokens := 0, 0, 0, 0, 0
	var stack []string
	allowed := map[string]string{"nmaprun": "", "host": "nmaprun", "status": "host", "address": "host", "hostnames": "host", "hostname": "hostnames", "ports": "host", "port": "ports", "state": "port", "service": "port", "scaninfo": "nmaprun", "verbose": "nmaprun", "debugging": "nmaprun", "runstats": "nmaprun", "finished": "runstats", "hosts": "runstats", "extraports": "ports", "extrareasons": "extraports", "times": "host"}
	addressCount, statusCount := 0, 0
	stateCount, serviceCount, portsCount, hostnamesCount := 0, 0, 0, 0
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ErrInvalid
		}
		tokens++
		if tokens > 32768 {
			return ErrLimit
		}
		switch x := t.(type) {
		case xml.Directive:
			return ErrInvalid
		case xml.ProcInst:
			if x.Target != "xml" || roots != 0 || tokens != 1 {
				return ErrInvalid
			}
		case xml.StartElement:
			if x.Name.Space != "" {
				return ErrInvalid
			}
			if depth == 0 {
				roots++
				if roots != 1 || x.Name.Local != "nmaprun" {
					return ErrInvalid
				}
			}
			parent := ""
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			want, ok := allowed[x.Name.Local]
			if !ok || want != parent {
				return ErrInvalid
			}
			depth++
			if depth > 16 {
				return ErrLimit
			}
			attrs := map[string]string{}
			for _, a := range x.Attr {
				if a.Name.Space != "" || len(a.Value) > 4096 {
					return ErrInvalid
				}
				if _, ok := attrs[a.Name.Local]; ok {
					return ErrInvalid
				}
				attrs[a.Name.Local] = a.Value
			}
			switch x.Name.Local {
			case "host":
				if parent != "nmaprun" {
					return ErrInvalid
				}
				hosts++
				if hosts > MaxHosts {
					return ErrLimit
				}
				addressCount, statusCount = 0, 0
				portsCount, hostnamesCount = 0, 0
			case "ports":
				portsCount++
				if portsCount > 1 {
					return ErrInvalid
				}
			case "hostnames":
				hostnamesCount++
				if hostnamesCount > 1 {
					return ErrInvalid
				}
			case "status":
				statusCount++
				if statusCount > 1 || (attrs["state"] != "up" && attrs["state"] != "down") {
					return ErrInvalid
				}
			case "address":
				if parent != "host" {
					return ErrInvalid
				}
				addressCount++
				if addressCount > 1 {
					return ErrInvalid
				}
				if attrs["addrtype"] != "ipv4" && attrs["addrtype"] != "ipv6" {
					return ErrInvalid
				}
				ip, err := netip.ParseAddr(attrs["addr"])
				if err != nil || ip.String() != attrs["addr"] || ip.Zone() != "" {
					return ErrInvalid
				}
				if (attrs["addrtype"] == "ipv4") != ip.Is4() {
					return ErrInvalid
				}
				if ip.String() != host {
					return ErrScope
				}
			case "port":
				stateCount, serviceCount = 0, 0
				if parent != "ports" {
					return ErrInvalid
				}
				ports++
				if ports > MaxFindings {
					return ErrLimit
				}
				p, err := strconv.Atoi(attrs["portid"])
				if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != attrs["portid"] || (attrs["protocol"] != "tcp" && attrs["protocol"] != "udp") {
					return ErrInvalid
				}
			case "state":
				stateCount++
				if stateCount > 1 {
					return ErrInvalid
				}
				switch attrs["state"] {
				case "open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered":
				default:
					return ErrInvalid
				}
			case "service":
				serviceCount++
				if serviceCount > 1 {
					return ErrInvalid
				}
			}
			stack = append(stack, x.Name.Local)
		case xml.EndElement:
			if x.Name.Local == "host" && (addressCount != 1 || statusCount != 1) {
				return ErrInvalid
			}
			if x.Name.Local == "port" && stateCount != 1 {
				return ErrInvalid
			}
			depth--
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if strings.TrimSpace(string(x)) != "" {
				return ErrInvalid
			}
		}
	}
	if roots != 1 || depth != 0 {
		return ErrInvalid
	}
	return nil
}

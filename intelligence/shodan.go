// Normalization adapted from the separately validated ZDS Intelligence Graph
// f04f57c. This file parses saved evidence only; it has no network transport.
package intelligence

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxResponse = 2 << 20

type hostPayload struct {
	IP         string           `json:"ip_str"`
	ASN        string           `json:"asn"`
	Org        string           `json:"org"`
	Hostnames  []string         `json:"hostnames"`
	Domains    []string         `json:"domains"`
	LastUpdate string           `json:"last_update"`
	Vulns      json.RawMessage  `json:"vulns"`
	Data       []servicePayload `json:"data"`
}
type servicePayload struct {
	IP        string          `json:"ip_str"`
	Port      int             `json:"port"`
	Transport string          `json:"transport"`
	Product   string          `json:"product"`
	Version   string          `json:"version"`
	Timestamp string          `json:"timestamp"`
	Hostnames []string        `json:"hostnames"`
	Vulns     json.RawMessage `json:"vulns"`
	Shodan    struct {
		Module string `json:"module"`
	} `json:"_shodan"`
	SSL *struct {
		Cert struct {
			Fingerprint map[string]string `json:"fingerprint"`
			Subject     map[string]string `json:"subject"`
			Expires     string            `json:"expires"`
			Extensions  []struct {
				Name string `json:"name"`
				Data string `json:"data"`
			} `json:"extensions"`
		} `json:"cert"`
	} `json:"ssl"`
}

var cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
var asnPattern = regexp.MustCompile(`^AS[0-9]{1,10}$`)
var fingerprintPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

func parseTime(s string) *time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999"} {
		if v, e := time.Parse(layout, s); e == nil {
			v = v.UTC()
			return &v
		}
	}
	return nil
}
func cves(raw json.RawMessage) []string {
	var list []string
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if json.Unmarshal(raw, &list) != nil {
		var m map[string]json.RawMessage
		if json.Unmarshal(raw, &m) != nil {
			return nil
		}
		for k := range m {
			list = append(list, k)
		}
	}
	out := []string{}
	seen := map[string]bool{}
	for _, v := range list {
		if cvePattern.MatchString(v) && !seen[v] {
			out = append(out, v)
			seen[v] = true
		}
	}
	sort.Strings(out)
	return out
}
func parseHost(raw []byte, target Entity, provider string, synthetic, retain bool) (Result, error) {
	var h hostPayload
	var out Result
	if len(raw) > maxResponse || json.Unmarshal(raw, &h) != nil {
		return out, ErrProvider
	}
	ip, e := netip.ParseAddr(h.IP)
	if e != nil || ip.Unmap().String() != target.Value || len(h.Data) > 128 || len(h.Hostnames)+len(h.Domains) > 128 || len(h.Vulns) > 65536 {
		return out, ErrProvider
	}
	observed := parseTime(h.LastUpdate)
	out.Evidence = NewEvidence(provider, "Shodan host lookup", raw, observed, 24*time.Hour, synthetic)
	out.Evidence.SourceURL = "https://www.shodan.io/host/" + url.PathEscape(target.Value)
	out.Evidence.Attribution = "Shodan; provider data © Shodan"
	if synthetic {
		out.Evidence.Rights = "ZDS synthetic fixture; no real provider data"
		out.Evidence.Attribution = "ZDS synthetic fixture, Shodan-compatible format"
		out.Evidence.SourceURL = ""
	}
	if retain {
		out.Evidence.Raw = append([]byte(nil), raw...)
		out.Evidence.RawState = "retained"
	}
	out.Entity(target)
	if asnPattern.MatchString(h.ASN) {
		out.Claim(target, "MEMBER_OF", NewEntity("ASN", h.ASN), observed, "PROVIDER_ASSERTION", nil)
	}
	if h.Org != "" && len(h.Org) <= 200 {
		// Organization display text is deliberately scoped to this source IP. Equal
		// names at two IPs do not merge organizations without registry identifiers.
		org := NewEntity("Organization", target.Value+"|"+h.Org)
		org.Label = h.Org
		org.Resolution = "unverified_candidate"
		out.Claim(target, "POTENTIALLY_OPERATED_BY", org, observed, "PROVIDER_ASSERTION", nil)
	}
	hostname := func(value string, t *time.Time) {
		if name, e := Domain(value); e == nil {
			n := NewEntity("Hostname", name)
			out.Claim(target, "REPORTED_HOSTNAME", n, t, "PROVIDER_ASSERTION", nil)
		}
	}
	for _, name := range h.Hostnames {
		hostname(name, observed)
	}
	for _, name := range h.Domains {
		if v, e := Domain(name); e == nil {
			out.Claim(target, "ASSOCIATED_DOMAIN", NewEntity("Domain", v), observed, "PROVIDER_ASSERTION", nil)
		}
	}
	indicate := func(entity Entity, list []string, t *time.Time) {
		for _, cve := range list {
			v := NewEntity("Vulnerability", cve)
			o := out.Claim(entity, "INDICATES", v, t, "PROVIDER_ASSERTION", nil)
			out.Findings = append(out.Findings, Finding{ID: NewID(), EntityID: entity.ID, CVE: cve, Status: Indicated, ObservationID: o, EvidenceID: out.Evidence.ID})
		}
	}
	indicate(target, cves(h.Vulns), observed)
	for _, b := range h.Data {
		if len(b.Hostnames) > 64 || len(b.Vulns) > 65536 {
			return Result{}, ErrProvider
		}
		if b.Port < 1 || b.Port > 65535 || (b.Transport != "tcp" && b.Transport != "udp") {
			return Result{}, ErrProvider
		}
		if b.IP != "" {
			v, e := netip.ParseAddr(b.IP)
			if e != nil || v.Unmap().String() != target.Value {
				return Result{}, ErrProvider
			}
		}
		when := parseTime(b.Timestamp) // Missing banner time stays unknown, never retrieval time.
		service := NewEntity("Service", target.Value+"/"+b.Transport+"/"+strconv.Itoa(b.Port))
		service.Label = strconv.Itoa(b.Port) + " / " + strings.ToUpper(b.Transport)
		attrs := map[string]string{"port": strconv.Itoa(b.Port), "transport": b.Transport}
		if len(b.Shodan.Module) <= 80 {
			attrs["service_hint"] = b.Shodan.Module
		}
		out.Claim(target, "HOSTS", service, when, "PROVIDER_ASSERTION", attrs)
		if b.Product != "" && len(b.Product) <= 120 && len(b.Version) <= 80 {
			tech := NewEntity("Technology", b.Product)
			out.Claim(service, "RUNS", tech, when, "PROVIDER_ASSERTION", map[string]string{"version": b.Version})
		}
		for _, name := range b.Hostnames {
			hostname(name, when)
		}
		indicate(service, cves(b.Vulns), when)
		if b.SSL != nil {
			cert := b.SSL.Cert
			if len(cert.Extensions) > 32 {
				return Result{}, ErrProvider
			}
			for _, extension := range cert.Extensions {
				if len(extension.Data) > 4096 {
					return Result{}, ErrProvider
				}
			}
			fp := strings.ToLower(cert.Fingerprint["sha256"])
			if fingerprintPattern.MatchString(fp) {
				entity := NewEntity("Certificate", fp)
				entity.Label = "SHA-256 " + fp[:12] + "…"
				attrs := map[string]string{}
				if len(cert.Expires) <= 40 {
					attrs["expires"] = cert.Expires
				}
				if len(cert.Subject["CN"]) <= 253 {
					attrs["subject_cn"] = cert.Subject["CN"]
				}
				out.Claim(service, "PRESENTS_CERTIFICATE", entity, when, "PROVIDER_ASSERTION", attrs)
				for _, ext := range cert.Extensions {
					if ext.Name == "subjectAltName" {
						for _, part := range strings.Split(ext.Data, ",") {
							part = strings.TrimSpace(part)
							if strings.HasPrefix(part, "DNS:") {
								name := strings.TrimPrefix(part, "DNS:")
								wild := strings.HasPrefix(name, "*.")
								name = strings.TrimPrefix(name, "*.")
								if value, e := Domain(name); e == nil {
									out.Claim(entity, "CONTAINS_SAN", NewEntity("Hostname", value), when, "PROVIDER_ASSERTION", map[string]string{"wildcard": strconv.FormatBool(wild)})
								}
							}
						}
					}
				}
			}
		}
		if len(out.Entities) > 300 || len(out.Observations) > 1500 {
			return Result{}, ErrBudget
		}
	}
	return out, nil
}

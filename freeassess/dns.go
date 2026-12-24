package freeassess

import (
	"context"
	"net"
	"strings"

	"github.com/saintzeroday/zds-core/email"
)

// Resolver is the subset of *net.Resolver the assessor needs. It is an
// interface so tests can inject a fixture resolver; *net.Resolver satisfies it
// directly. DNS resolution is passive — it queries public resolvers, never the
// target's hosts.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// commonDKIMSelectors are the selectors we probe for a DKIM record. DKIM has no
// discovery mechanism, so we try the widely-used defaults.
var commonDKIMSelectors = []string{"default", "google", "selector1", "selector2", "k1", "s1", "dkim", "mail"}

// runDNS resolves the apex domain's core records.
func (a *Assessor) runDNS(ctx context.Context, domain string) (*DNSResult, error) {
	res := &DNSResult{}

	if addrs, err := a.resolver.LookupHost(ctx, domain); err == nil {
		res.A = addrs
	}
	if mxs, err := a.resolver.LookupMX(ctx, domain); err == nil {
		for _, mx := range mxs {
			res.MX = append(res.MX, strings.TrimSuffix(mx.Host, "."))
		}
	}
	if nss, err := a.resolver.LookupNS(ctx, domain); err == nil {
		for _, ns := range nss {
			res.NS = append(res.NS, strings.TrimSuffix(ns.Host, "."))
		}
	}
	if txts, err := a.resolver.LookupTXT(ctx, domain); err == nil {
		res.TXT = txts
	}
	if cname, err := a.resolver.LookupCNAME(ctx, domain); err == nil {
		cname = strings.TrimSuffix(cname, ".")
		if !strings.EqualFold(cname, domain) {
			res.CNAME = cname
		}
	}

	// A record set is the minimum signal that the domain resolves at all.
	if len(res.A) == 0 && len(res.MX) == 0 && len(res.NS) == 0 && len(res.TXT) == 0 {
		return res, errNoDNS
	}
	return res, nil
}

// runEmail fetches SPF/DMARC/DKIM records over DNS and scores them with the
// existing email package parsers.
func (a *Assessor) runEmail(ctx context.Context, domain string) (*EmailResult, error) {
	out := &EmailResult{}
	posture := email.DomainPosture{Domain: domain}

	// SPF lives in a TXT record at the apex, starting with "v=spf1".
	if txts, err := a.resolver.LookupTXT(ctx, domain); err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
				out.SPFRecord = t
				posture.SPFRecord = t
				valid, _, issues := email.AnalyzeSPF(t)
				out.SPFValid = valid
				out.SPFIssues = issues
				posture.SPFValid = valid
				break
			}
		}
	}

	// DMARC lives in a TXT record at _dmarc.<domain>.
	if txts, err := a.resolver.LookupTXT(ctx, "_dmarc."+domain); err == nil {
		for _, t := range txts {
			if strings.Contains(strings.ToLower(t), "v=dmarc1") {
				out.DMARCRecord = t
				posture.DMARCRecord = t
				if parsed, perr := email.ParseDMARC(t); perr == nil {
					out.DMARCPolicy = parsed.Policy
					posture.DMARCPolicy = parsed.Policy
					posture.DMARCPct = parsed.Pct
					posture.DMARCRua = parsed.RUA
				}
				_, _, issues := email.AnalyzeDMARC(t)
				out.DMARCIssues = issues
				break
			}
		}
	}

	// DKIM lives at <selector>._domainkey.<domain>. We probe common selectors.
	for _, sel := range commonDKIMSelectors {
		txts, err := a.resolver.LookupTXT(ctx, sel+"._domainkey."+domain)
		if err != nil {
			continue
		}
		for _, t := range txts {
			if strings.Contains(strings.ToLower(t), "v=dkim1") || strings.Contains(strings.ToLower(t), "k=rsa") || strings.Contains(t, "p=") {
				out.DKIMFound = true
				posture.DKIMSelector = sel
				posture.DKIMRecord = t
				valid, _, issues := email.AnalyzeDKIM(t)
				out.DKIMValid = valid
				posture.DKIMValid = valid
				out.DKIMIssues = issues
				break
			}
		}
		if out.DKIMFound {
			break
		}
	}

	out.Score = email.ScoreDomain(posture)
	return out, nil
}

// publicIPs filters a set of resolved addresses down to routable, public IPs.
// Private, loopback, link-local, CGNAT, and other reserved space is dropped —
// we never look those up (SSRF / internal-target defense, and Shodan has no
// data for them anyway).
func publicIPs(addrs []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, a := range addrs {
		ip := net.ParseIP(a)
		if ip == nil || !isPublicIP(ip) {
			continue
		}
		s := ip.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// isPublicIP reports whether ip is globally routable (not private/reserved).
func isPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	// CGNAT 100.64.0.0/10 and reserved 0.0.0.0/8 are not covered by IsPrivate.
	for _, cidr := range reservedCIDRs {
		if cidr.Contains(ip) {
			return false
		}
	}
	return true
}

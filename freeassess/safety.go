package freeassess

import (
	"errors"
	"net"
	"strings"
)

var errNoDNS = errors.New("domain does not resolve")

// reservedCIDRs are ranges that net.IP.IsPrivate / IsLoopback do not cover but
// which must never be assessed (CGNAT, "this network", benchmarking, TEST-NET,
// and IPv6 unique-local / documentation space).
var reservedCIDRs = mustCIDRs(
	"0.0.0.0/8",       // "this" network
	"100.64.0.0/10",   // CGNAT (RFC 6598)
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1 (documentation)
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"192.88.99.0/24",  // 6to4 relay anycast (deprecated)
	"240.0.0.0/4",     // reserved (future use)
	"fc00::/7",        // IPv6 unique local
	"2001:db8::/32",   // IPv6 documentation
	"2002::/16",       // 6to4
	"64:ff9b::/96",    // NAT64 well-known prefix
)

func mustCIDRs(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic("freeassess: bad reserved CIDR " + c + ": " + err.Error())
		}
		out = append(out, n)
	}
	return out
}

// deniedTLDs are top-level domains we refuse to assess outright. Government and
// military domains are off-limits regardless of who submits them.
var deniedTLDs = map[string]bool{
	"gov": true,
	"mil": true,
}

// deniedSuffixes catches second-level government/critical suffixes used outside
// the US (extend as needed).
var deniedSuffixes = []string{
	".gov.uk", ".gov.au", ".gov.ca", ".mil.uk", ".police.uk",
	".gc.ca", ".mod.uk", ".nhs.uk",
}

// ValidateDomain checks that s is a syntactically valid, assessable registrable
// domain. It rejects IP literals, malformed names, and denylisted TLDs. It does
// NOT resolve — resolution-based rejection (private IPs) happens separately, at
// assessment time, so DNS-rebinding cannot bypass the check.
//
// Returns the normalized (lowercased, trailing-dot-stripped) domain on success.
func ValidateDomain(s string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(s))
	d = strings.TrimSuffix(d, ".")

	if d == "" {
		return "", errors.New("domain is empty")
	}
	if len(d) > 253 {
		return "", errors.New("domain too long")
	}
	// Reject anything that parses as an IP literal (v4 or v6, bracketed or not).
	if net.ParseIP(d) != nil || net.ParseIP(strings.Trim(d, "[]")) != nil {
		return "", errors.New("ip literals are not allowed; enter a domain name")
	}
	if strings.ContainsAny(d, " \t\r\n/\\@:") {
		return "", errors.New("domain contains invalid characters")
	}
	if strings.Contains(d, "..") {
		return "", errors.New("domain has an empty label")
	}

	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", errors.New("domain must have at least two labels")
	}
	for _, l := range labels {
		if l == "" {
			return "", errors.New("domain has an empty label")
		}
		if len(l) > 63 {
			return "", errors.New("domain label too long")
		}
		if strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return "", errors.New("domain label cannot start or end with a hyphen")
		}
		for _, r := range l {
			if !(r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z')) {
				return "", errors.New("domain contains invalid characters")
			}
		}
	}

	tld := labels[len(labels)-1]
	if deniedTLDs[tld] {
		return "", errors.New("government and military domains cannot be assessed")
	}
	for _, suf := range deniedSuffixes {
		if strings.HasSuffix("."+d, suf) {
			return "", errors.New("this domain is on the assessment denylist")
		}
	}

	return d, nil
}

// IsAssessableIP reports whether an IP may be looked up (public and routable).
// Exported for the endpoint's post-resolution re-check.
func IsAssessableIP(ip net.IP) bool { return isPublicIP(ip) }

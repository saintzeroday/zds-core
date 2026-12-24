package api

import (
	"net"
	"net/http"
)

// Cloudflare-proxy support for the PUBLIC free-assessment endpoints only.
//
// When the free-assessment site is served behind Cloudflare's proxy (orange
// cloud), every request's RemoteAddr is a Cloudflare edge IP, which would
// collapse the per-IP rate limits into a single bucket. To recover the real
// visitor IP we trust the CF-Connecting-IP header — but ONLY when the immediate
// peer (RemoteAddr) is inside Cloudflare's published ranges, so an attacker
// connecting directly cannot spoof the header.
//
// This trust is scoped to the free-assessment handlers. The agent/API endpoints
// use direct TLS with cert pinning and continue to use RemoteAddr verbatim.

// cloudflareCIDRs are Cloudflare's published edge ranges (cloudflare.com/ips).
// These change rarely; refresh if Cloudflare updates them.
var cloudflareCIDRs = mustParseCIDRs(
	// IPv4
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	// IPv6
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
)

func mustParseCIDRs(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic("api: bad Cloudflare CIDR " + c + ": " + err.Error())
		}
		out = append(out, n)
	}
	return out
}

// WithTrustedCloudflare makes the public free-assessment endpoints resolve the
// client IP from CF-Connecting-IP when the request arrives via a Cloudflare edge.
func WithTrustedCloudflare() Option {
	return func(s *Server) { s.trustCloudflare = true }
}

// freeAssessClientIP returns the real client IP for a free-assessment request.
// With Cloudflare trust enabled and the peer inside a Cloudflare range, it uses
// the validated CF-Connecting-IP header; otherwise it falls back to RemoteAddr.
func (s *Server) freeAssessClientIP(r *http.Request) string {
	host := clientIP(r) // RemoteAddr host — never header-derived
	if !s.trustCloudflare {
		return host
	}
	peer := net.ParseIP(host)
	if peer == nil {
		return host
	}
	inCF := false
	for _, n := range cloudflareCIDRs {
		if n.Contains(peer) {
			inCF = true
			break
		}
	}
	if !inCF {
		// Direct connection not via Cloudflare — do NOT trust the header.
		return host
	}
	if cf := r.Header.Get("CF-Connecting-IP"); cf != "" {
		if ip := net.ParseIP(cf); ip != nil {
			return ip.String()
		}
	}
	return host
}

package freeassess

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/enrichment"
)

// ShodanLookup is the passive Shodan capability the assessor needs: a lookup of
// pre-existing host data by IP. *enrichment.ShodanEnricher satisfies it. It must
// never trigger an on-demand scan.
type ShodanLookup interface {
	LookupHost(ctx context.Context, ip string) (*enrichment.ShodanHostResult, error)
}

// runShodan looks up each candidate IP in Shodan, concurrently and bounded.
// Credit-protection controls live here: the IP set is de-duplicated and capped,
// and every IP has already been filtered to public/routable space by the
// caller. Individual lookup failures are non-fatal.
func (a *Assessor) runShodan(ctx context.Context, ips []string) (*ShodanResult, []CertInfo, error) {
	out := &ShodanResult{}
	if a.shodan == nil {
		return out, nil, errShodanUnavailable
	}

	// Cap fan-out so a domain with hundreds of subdomains cannot translate into
	// hundreds of Shodan lookups (credit-burn defense).
	cap := a.cfg.MaxShodanIPs
	if cap <= 0 {
		cap = defaultMaxShodanIPs
	}
	if len(ips) > cap {
		ips = ips[:cap]
		out.IPsCapped = true
	}
	out.IPsQueried = len(ips)

	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		sem   = make(chan struct{}, a.shodanConcurrency())
		certs []CertInfo
	)

	// Global daily budget lives in the Shodan enricher, so it only counts LIVE
	// API calls — cache hits are free and never drain it (fixes the cheap
	// feature-DoS where cached IPs would burn the budget). When it trips, the
	// enricher returns ErrDailyBudgetExhausted; we record it for the report and
	// let the remaining lookups fail the same way cheaply.
	var budgetHit atomic.Bool
	for _, ip := range ips {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			lctx, cancel := context.WithTimeout(ctx, a.perLookupTimeout())
			defer cancel()

			res, err := a.shodan.LookupHost(lctx, ip)
			if err != nil {
				if errors.Is(err, enrichment.ErrDailyBudgetExhausted) {
					budgetHit.Store(true)
				}
				return
			}
			if res == nil {
				return
			}
			exp := toHostExposure(ip, res)
			hostCerts := a.certsFromHost(ip, res)

			mu.Lock()
			certs = append(certs, hostCerts...)
			if len(exp.OpenPorts) > 0 || len(exp.Vulns) > 0 {
				out.Hosts = append(out.Hosts, exp)
				out.TotalOpen += len(exp.OpenPorts)
				out.TotalVulns += len(exp.Vulns)
			}
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	out.BudgetExhausted = budgetHit.Load()

	sort.Slice(out.Hosts, func(i, j int) bool {
		hi, hj := out.Hosts[i], out.Hosts[j]
		if len(hi.Vulns) != len(hj.Vulns) {
			return len(hi.Vulns) > len(hj.Vulns)
		}
		if len(hi.OpenPorts) != len(hj.OpenPorts) {
			return len(hi.OpenPorts) > len(hj.OpenPorts)
		}
		return hi.IP < hj.IP
	})
	return out, certs, nil
}

// certsFromHost extracts TLS certificate metadata from a host's Shodan banners
// and runs the existing easm cert analysis to flag expiry / weak algorithms.
// This is passive: the cert data comes from Shodan's scans, not a live TLS dial.
func (a *Assessor) certsFromHost(ip string, res *enrichment.ShodanHostResult) []CertInfo {
	var out []CertInfo
	for _, svc := range res.Services {
		if svc.SSL == nil || svc.SSL.Cert == nil {
			continue
		}
		c := svc.SSL.Cert
		cert := &easm.Certificate{
			Subject: flattenDN(c.Subject),
			Issuer:  flattenDN(c.Issuer),
			Source:  "shodan",
		}
		if t := parseShodanCertTime(c.Expires); !t.IsZero() {
			cert.NotAfter = t
			// easm.Engine sets IsExpired / IsExpiringSoon from NotAfter, and
			// IsWeakAlgorithm from the signature algorithm string. Only run when
			// we have a real expiry, else a zero time reads as "expired".
			a.engine.CheckCertificateAlgorithm(cert, c.SigAlg)
		} else {
			cert.IsWeakAlgorithm = isWeakSigAlg(c.SigAlg)
		}

		out = append(out, CertInfo{
			Host:           ip,
			Subject:        cert.Subject,
			Issuer:         cert.Issuer,
			NotAfter:       cert.NotAfter,
			IsExpired:      cert.IsExpired,
			IsExpiringSoon: cert.IsExpiringSoon,
			IsWeakAlgo:     cert.IsWeakAlgorithm,
			Source:         "shodan",
		})
	}
	return out
}

func flattenDN(dn map[string]string) string {
	if cn, ok := dn["CN"]; ok && cn != "" {
		return cn
	}
	var parts []string
	for k, v := range dn {
		parts = append(parts, k+"="+v)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

var shodanCertTimeFormats = []string{
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05",
	time.RFC3339,
	"Jan 2 15:04:05 2006 MST",
}

func parseShodanCertTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, f := range shodanCertTimeFormats {
		if t, err := time.Parse(f, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func toHostExposure(ip string, res *enrichment.ShodanHostResult) HostExposure {
	exp := HostExposure{
		IP:        ip,
		Hostnames: res.Hostnames,
		Org:       res.Org,
		Vulns:     res.Vulns,
		LastSeen:  res.LastUpdate,
	}
	ports := append([]int(nil), res.Ports...)
	sort.Ints(ports)
	exp.OpenPorts = ports
	for _, svc := range res.Services {
		if svc.Product == "" && svc.Version == "" {
			continue
		}
		exp.Services = append(exp.Services, HostService{
			Port:    svc.Port,
			Product: svc.Product,
			Version: svc.Version,
		})
	}
	return exp
}

func (a *Assessor) shodanConcurrency() int {
	if a.cfg.ShodanConcurrency > 0 {
		return a.cfg.ShodanConcurrency
	}
	return 4
}

func (a *Assessor) perLookupTimeout() time.Duration {
	if a.cfg.PerCheckTimeout > 0 {
		return a.cfg.PerCheckTimeout
	}
	return defaultPerCheckTimeout
}

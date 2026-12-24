package freeassess

import (
	"context"
	"sort"
	"strings"
	"sync"

	"github.com/saintzeroday/zds-core/easm"
)

// defaultSubdomainPrefixes are probed via resolver-only DNS lookups. This is
// enumeration of the target's own namespace against public resolvers — no
// packet reaches the target's hosts.
var defaultSubdomainPrefixes = []string{
	"www", "mail", "webmail", "smtp", "imap", "pop", "ns1", "ns2",
	"vpn", "remote", "portal", "api", "dev", "staging", "test", "admin",
	"app", "blog", "shop", "cpanel", "autodiscover", "m", "mobile",
	"git", "gitlab", "jenkins", "ftp", "sftp", "cloud",
}

const (
	maxCTResolve = 40  // cap how many CT-discovered names we resolve for IPs
	maxCTNames   = 500 // cap total CT names tracked, bounding memory on huge histories
)

// runSubdomains discovers subdomains two passive ways — resolver brute-force
// over a common-prefix wordlist, and Certificate Transparency logs — then
// resolves each to public IPs so the Shodan phase has targets.
func (a *Assessor) runSubdomains(ctx context.Context, domain string) ([]Subdomain, error) {
	found := map[string]*Subdomain{}
	var mu sync.Mutex

	add := func(name, source string, ips []string) {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if name == "" || name == domain {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if existing, ok := found[name]; ok {
			existing.IPs = mergeStrings(existing.IPs, ips)
			return
		}
		found[name] = &Subdomain{Name: name, Source: source, IPs: ips}
	}

	// 1. Resolver brute-force.
	prefixes := a.cfg.SubdomainPrefixes
	if len(prefixes) == 0 {
		prefixes = defaultSubdomainPrefixes
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, p := range prefixes {
		wg.Add(1)
		go func(fqdn string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			addrs, err := a.resolver.LookupHost(ctx, fqdn)
			if err != nil || len(addrs) == 0 {
				return
			}
			add(fqdn, easm.SourceDNSEnumeration, publicIPs(addrs))
		}(p + "." + domain)
	}
	wg.Wait()

	// 2. Certificate Transparency (passive third-party). Resolve a bounded set
	// of newly-seen names to collect their IPs.
	if a.ctLookup != nil {
		if names, err := a.ctLookup(ctx, domain); err == nil {
			var ctToResolve []string
			mu.Lock()
			for _, n := range names {
				// Bound total tracked names so a domain with a pathologically large
				// CT history can't inflate the map (memory hygiene).
				if len(found) >= maxCTNames {
					break
				}
				n = strings.ToLower(strings.TrimSuffix(n, "."))
				if n == "" || n == domain || !strings.HasSuffix(n, "."+domain) {
					continue
				}
				if _, ok := found[n]; !ok {
					found[n] = &Subdomain{Name: n, Source: easm.SourceCertificateTransparency}
					if len(ctToResolve) < maxCTResolve {
						ctToResolve = append(ctToResolve, n)
					}
				}
			}
			mu.Unlock()

			var wg2 sync.WaitGroup
			for _, n := range ctToResolve {
				wg2.Add(1)
				go func(name string) {
					defer wg2.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					addrs, err := a.resolver.LookupHost(ctx, name)
					if err != nil {
						return
					}
					mu.Lock()
					if s, ok := found[name]; ok {
						s.IPs = mergeStrings(s.IPs, publicIPs(addrs))
					}
					mu.Unlock()
				}(n)
			}
			wg2.Wait()
		}
	}

	out := make([]Subdomain, 0, len(found))
	for _, s := range found {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func mergeStrings(a, b []string) []string {
	seen := map[string]bool{}
	for _, x := range a {
		seen[x] = true
	}
	for _, x := range b {
		if !seen[x] {
			seen[x] = true
			a = append(a, x)
		}
	}
	return a
}

package easm

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// AssetStore defines the persistence interface needed by DiscoveryEngine.
type AssetStore interface {
	InsertExternalAsset(a *ExternalAsset) (int64, error)
	InsertSubdomain(sub *SubdomainRecord) (int64, error)
}

// DiscoveryEngine performs external attack surface discovery.
//
// The engine is configurable via functional options (WithTenantID, WithHTTPClient,
// WithRateInterval). DNS resolver functions (lookupHost, lookupCNAME) are
// overridable for testing -- production uses net.LookupHost / net.LookupCNAME.
//
// Rate limiting is enforced between network operations (default 100ms) to avoid
// overwhelming DNS servers and crt.sh during enumeration.
type DiscoveryEngine struct {
	store      AssetStore
	engine     *Engine
	httpClient *http.Client
	tenantID   int64

	// resolver is overridable for testing.
	lookupHost  func(host string) ([]string, error)
	lookupCNAME func(host string) (string, error)

	// rate limiter: minimum interval between operations.
	rateInterval time.Duration
	lastOp       time.Time
	mu           sync.Mutex
}

// DiscoveryOption configures a DiscoveryEngine.
type DiscoveryOption func(*DiscoveryEngine)

// WithTenantID sets the tenant ID for discovered assets.
func WithTenantID(id int64) DiscoveryOption {
	return func(d *DiscoveryEngine) {
		d.tenantID = id
	}
}

// WithHTTPClient sets a custom HTTP client (useful for testing).
func WithHTTPClient(c *http.Client) DiscoveryOption {
	return func(d *DiscoveryEngine) {
		d.httpClient = c
	}
}

// WithRateInterval sets the minimum interval between network operations.
func WithRateInterval(interval time.Duration) DiscoveryOption {
	return func(d *DiscoveryEngine) {
		d.rateInterval = interval
	}
}

// NewDiscoveryEngine creates a new DiscoveryEngine.
func NewDiscoveryEngine(store AssetStore, opts ...DiscoveryOption) *DiscoveryEngine {
	d := &DiscoveryEngine{
		store:  store,
		engine: NewEngine(),
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		tenantID:     1,
		lookupHost:   net.LookupHost,
		lookupCNAME:  net.LookupCNAME,
		rateInterval: 100 * time.Millisecond,
	}
	for _, opt := range opts {
		opt(d)
	}
	return d
}

// commonSubdomainPrefixes are tried during DNS enumeration.
var commonSubdomainPrefixes = []string{
	"www", "mail", "ftp", "api", "dev", "staging", "admin", "vpn",
	"remote", "owa", "autodiscover", "webmail", "mx", "ns1", "ns2",
	"smtp", "pop", "imap", "test", "portal", "cdn", "app", "git",
	"ci", "jenkins", "grafana", "monitor", "status", "docs",
}

// SubdomainResult holds the result of a subdomain enumeration.
type SubdomainResult struct {
	Subdomain string
	IPs       []string
	CNAME     string
	Source    string
}

// PortResult holds the result of a port scan against a host.
type PortResult struct {
	Host string
	Port int
	Open bool
}

// DiscoveryResult holds the aggregate output of a full discovery run.
type DiscoveryResult struct {
	Domain     string
	Subdomains []SubdomainResult
	Ports      []PortResult
	Assets     []ExternalAsset
}

// rateLimit enforces minimum interval between operations.
func (d *DiscoveryEngine) rateLimit() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.rateInterval <= 0 {
		return
	}
	elapsed := time.Since(d.lastOp)
	if elapsed < d.rateInterval {
		time.Sleep(d.rateInterval - elapsed)
	}
	d.lastOp = time.Now()
}

// DiscoverSubdomains performs DNS enumeration for common subdomain prefixes.
func (d *DiscoveryEngine) DiscoverSubdomains(ctx context.Context, domain string) ([]SubdomainResult, error) {
	if domain == "" {
		return nil, fmt.Errorf("domain must not be empty")
	}

	var results []SubdomainResult

	for _, prefix := range commonSubdomainPrefixes {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		default:
		}

		d.rateLimit()
		fqdn := prefix + "." + domain

		ips, err := d.lookupHost(fqdn)
		if err != nil {
			// DNS lookup failure means subdomain doesn't exist — skip it.
			continue
		}
		if len(ips) == 0 {
			continue
		}

		result := SubdomainResult{
			Subdomain: fqdn,
			IPs:       ips,
			Source:    SourceDNSEnumeration,
		}

		// Try CNAME lookup.
		cname, err := d.lookupCNAME(fqdn)
		if err == nil && cname != "" && cname != fqdn+"." {
			result.CNAME = strings.TrimSuffix(cname, ".")
		}

		results = append(results, result)
	}

	return results, nil
}

// crtShEntry represents a single entry from the crt.sh JSON API.
type crtShEntry struct {
	NameValue string `json:"name_value"`
	IssuerName string `json:"issuer_name"`
}

// CheckCertTransparency queries crt.sh for certificate transparency logs.
func (d *DiscoveryEngine) CheckCertTransparency(ctx context.Context, domain string) ([]SubdomainResult, error) {
	if domain == "" {
		return nil, fmt.Errorf("domain must not be empty")
	}

	d.rateLimit()

	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating crt.sh request: %w", err)
	}
	req.Header.Set("User-Agent", "ZDS-Core/2.0 EASM Discovery")

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("querying crt.sh: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crt.sh returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024)) // 10MB limit
	if err != nil {
		return nil, fmt.Errorf("reading crt.sh response: %w", err)
	}

	return parseCrtShResponse(body, domain)
}

// parseCrtShResponse parses the JSON response from crt.sh and deduplicates results.
func parseCrtShResponse(data []byte, domain string) ([]SubdomainResult, error) {
	var entries []crtShEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parsing crt.sh json: %w", err)
	}

	seen := make(map[string]bool)
	var results []SubdomainResult

	for _, entry := range entries {
		// name_value can contain multiple names separated by newlines.
		names := strings.Split(entry.NameValue, "\n")
		for _, name := range names {
			name = strings.TrimSpace(strings.ToLower(name))
			if name == "" {
				continue
			}
			// Skip wildcard entries, keep the base.
			name = strings.TrimPrefix(name, "*.")
			if !strings.HasSuffix(name, "."+domain) && name != domain {
				continue
			}
			if seen[name] {
				continue
			}
			seen[name] = true

			results = append(results, SubdomainResult{
				Subdomain: name,
				Source:    SourceCertificateTransparency,
			})
		}
	}

	return results, nil
}

// DefaultPorts is a common set of ports to scan.
var DefaultPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
	993, 995, 1433, 1521, 3306, 3389, 5432, 5900,
	5985, 5986, 6379, 8080, 8443, 9090, 27017,
}

// DiscoverPorts performs a TCP connect scan against the given host and ports.
func (d *DiscoveryEngine) DiscoverPorts(ctx context.Context, host string, ports []int) ([]PortResult, error) {
	if host == "" {
		return nil, fmt.Errorf("host must not be empty")
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("ports must not be empty")
	}

	timeout := 2 * time.Second
	var results []PortResult

	for _, port := range ports {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		default:
		}

		d.rateLimit()

		addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
		conn, err := net.DialTimeout("tcp", addr, timeout)
		result := PortResult{
			Host: host,
			Port: port,
			Open: err == nil,
		}
		if conn != nil {
			conn.Close()
		}
		results = append(results, result)
	}

	return results, nil
}

// FullDiscovery orchestrates subdomain enumeration, cert transparency,
// port scanning, creates ExternalAsset records, and saves to store.
func (d *DiscoveryEngine) FullDiscovery(ctx context.Context, domain string) (*DiscoveryResult, error) {
	if domain == "" {
		return nil, fmt.Errorf("domain must not be empty")
	}

	result := &DiscoveryResult{Domain: domain}

	// Step 1: DNS subdomain enumeration.
	dnsSubs, err := d.DiscoverSubdomains(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("subdomain enumeration: %w", err)
	}
	result.Subdomains = append(result.Subdomains, dnsSubs...)

	// Step 2: Certificate transparency.
	ctSubs, err := d.CheckCertTransparency(ctx, domain)
	if err != nil {
		// CT is best-effort — log but don't fail the whole discovery.
		ctSubs = nil
	}
	result.Subdomains = append(result.Subdomains, ctSubs...)

	// Step 3: Collect unique IPs from DNS results for port scanning.
	ipSet := make(map[string]bool)
	for _, sub := range dnsSubs {
		for _, ip := range sub.IPs {
			ipSet[ip] = true
		}
	}

	// Step 4: Port scan each unique IP.
	for ip := range ipSet {
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		default:
		}

		portResults, err := d.DiscoverPorts(ctx, ip, DefaultPorts)
		if err != nil {
			continue
		}
		result.Ports = append(result.Ports, portResults...)
	}

	// Step 5: Create and save assets.
	now := time.Now()

	// Save subdomain assets from DNS enumeration.
	for _, sub := range dnsSubs {
		ipAddr := ""
		if len(sub.IPs) > 0 {
			ipAddr = sub.IPs[0]
		}

		asset := ExternalAsset{
			TenantID:  d.tenantID,
			Type:      AssetSubdomain,
			Value:     sub.Subdomain,
			Hostname:  sub.Subdomain,
			IPAddress: ipAddr,
			Source:    sub.Source,
			RiskLevel: RiskInfo,
			FirstSeen: now,
			LastSeen:  now,
			IsNew:     true,
		}
		d.engine.ScoreAsset(&asset)

		if d.store != nil {
			if _, err := d.store.InsertExternalAsset(&asset); err != nil {
				continue
			}
		}
		result.Assets = append(result.Assets, asset)

		// Save subdomain record.
		if d.store != nil {
			subRecord := SubdomainRecord{
				TenantID:   d.tenantID,
				Domain:     domain,
				Subdomain:  sub.Subdomain,
				RecordType: "A",
				Value:      ipAddr,
				Source:     sub.Source,
				IsActive:   true,
				FirstSeen:  now,
				LastSeen:   now,
			}
			d.store.InsertSubdomain(&subRecord)
		}
	}

	// Save open port assets.
	for _, pr := range result.Ports {
		if !pr.Open {
			continue
		}

		asset := ExternalAsset{
			TenantID:  d.tenantID,
			Type:      AssetOpenPort,
			Value:     fmt.Sprintf("%s:%d", pr.Host, pr.Port),
			Hostname:  domain,
			IPAddress: pr.Host,
			Port:      pr.Port,
			Protocol:  "tcp",
			Source:    SourcePortScan,
			RiskLevel: RiskInfo,
			FirstSeen: now,
			LastSeen:  now,
			IsNew:     true,
		}
		d.engine.ScoreAsset(&asset)

		if d.store != nil {
			if _, err := d.store.InsertExternalAsset(&asset); err != nil {
				continue
			}
		}
		result.Assets = append(result.Assets, asset)
	}

	return result, nil
}

package sentinel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// FirewallVendor enumerates supported commercial and open-source firewalls
// controllable via API when zds-agent sits behind the perimeter firewall.
type FirewallVendor string

const (
	FirewallOPNsense  FirewallVendor = "opnsense"
	FirewallPfSense   FirewallVendor = "pfsense"
	FirewallPaloAlto  FirewallVendor = "paloalto"
	FirewallFortiGate FirewallVendor = "fortigate"
)

// FirewallConfig configures an API-backed firewall connector (zero globals).
type FirewallConfig struct {
	Vendor         FirewallVendor `json:"vendor"`
	BaseURL        string         `json:"base_url"`
	AliasOrTag     string         `json:"alias_or_tag,omitempty"` // default: "zds_sentinel_block"
	APIKey         string         `json:"-"`                      // never serialized
	APISecret      string         `json:"-"`                      // OPNsense basic-auth secret; never serialized
	ProtectedIPs   []string       `json:"protected_ips,omitempty"`
	DefaultLease   time.Duration  `json:"default_lease,omitempty"`
	RequestTimeout time.Duration  `json:"request_timeout,omitempty"`
}

// FirewallActionReceipt is the verifiable audit record of a block or rollback
// issued to an upstream perimeter firewall.
type FirewallActionReceipt struct {
	Vendor     FirewallVendor `json:"vendor"`
	Action     string         `json:"action"` // block_ip | unblock_ip
	IP         string         `json:"ip"`
	AliasOrTag string         `json:"alias_or_tag"`
	Reason     string         `json:"reason,omitempty"`
	ExpiresAt  string         `json:"expires_at,omitempty"`
	Executed   bool           `json:"executed"`
	HTTPStatus int            `json:"http_status,omitempty"`
	Error      string         `json:"error,omitempty"`
	Timestamp  string         `json:"timestamp"`
}

type firewallLease struct {
	ip        string
	expiresAt time.Time
}

// FirewallConnector pushes reversible, auto-expiring IP blocks to commercial
// and open-source firewalls (OPNsense, pfSense, Palo Alto PAN-OS, FortiGate)
// from a Sentinel agent deployed behind the firewall.
type FirewallConnector struct {
	cfg       FirewallConfig
	client    *http.Client
	protected map[string]struct{}

	mu     sync.Mutex
	leases map[string]firewallLease
}

// NewFirewallConnector constructs a validated FirewallConnector with injectable HTTP client.
func NewFirewallConnector(cfg FirewallConfig, client *http.Client) (*FirewallConnector, error) {
	switch cfg.Vendor {
	case FirewallOPNsense, FirewallPfSense, FirewallPaloAlto, FirewallFortiGate:
	default:
		return nil, fmt.Errorf("unsupported firewall vendor %q", cfg.Vendor)
	}
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if cfg.BaseURL == "" {
		return nil, fmt.Errorf("firewall base_url is required")
	}
	if _, err := url.ParseRequestURI(cfg.BaseURL); err != nil {
		return nil, fmt.Errorf("invalid firewall base_url: %w", err)
	}
	if strings.TrimSpace(cfg.AliasOrTag) == "" {
		cfg.AliasOrTag = "zds_sentinel_block"
	}
	if cfg.DefaultLease <= 0 {
		cfg.DefaultLease = 30 * time.Minute
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 10 * time.Second
	}
	if client == nil {
		client = &http.Client{Timeout: cfg.RequestTimeout}
	}
	prot := make(map[string]struct{}, len(cfg.ProtectedIPs))
	for _, raw := range cfg.ProtectedIPs {
		if parsed := net.ParseIP(strings.TrimSpace(raw)); parsed != nil {
			prot[parsed.String()] = struct{}{}
		}
	}
	return &FirewallConnector{
		cfg:       cfg,
		client:    client,
		protected: prot,
		leases:    make(map[string]firewallLease),
	}, nil
}

// BlockIP validates ip (rejecting loopback, unspecified, multicast, and
// protected management/gateway IPs) and adds it to the firewall's dynamic block list.
func (fc *FirewallConnector) BlockIP(ctx context.Context, rawIP, reason string, ttl time.Duration) (FirewallActionReceipt, error) {
	now := time.Now().UTC()
	receipt := FirewallActionReceipt{
		Vendor:     fc.cfg.Vendor,
		Action:     "block_ip",
		IP:         strings.TrimSpace(rawIP),
		AliasOrTag: fc.cfg.AliasOrTag,
		Reason:     RedactSecrets(strings.TrimSpace(reason)),
		Timestamp:  now.Format(time.RFC3339),
	}
	parsed := net.ParseIP(receipt.IP)
	if parsed == nil {
		receipt.Error = "invalid ip address"
		return receipt, fmt.Errorf("invalid ip address %q", rawIP)
	}
	canonIP := parsed.String()
	receipt.IP = canonIP
	if parsed.IsLoopback() || parsed.IsUnspecified() || parsed.IsMulticast() || parsed.IsLinkLocalUnicast() {
		receipt.Error = "refused to block protected local/special ip"
		return receipt, fmt.Errorf("refused to block protected special ip %s", canonIP)
	}
	if _, isProt := fc.protected[canonIP]; isProt {
		receipt.Error = "refused to block protected management or gateway ip"
		return receipt, fmt.Errorf("refused to block protected ip %s", canonIP)
	}
	if ttl <= 0 {
		ttl = fc.cfg.DefaultLease
	}

	status, err := fc.dispatch(ctx, true, canonIP)
	receipt.HTTPStatus = status
	if err != nil {
		receipt.Error = RedactSecrets(err.Error())
		return receipt, err
	}

	exp := now.Add(ttl)
	receipt.Executed = true
	receipt.ExpiresAt = exp.Format(time.RFC3339)

	fc.mu.Lock()
	fc.leases[canonIP] = firewallLease{ip: canonIP, expiresAt: exp}
	fc.mu.Unlock()
	return receipt, nil
}

// UnblockIP removes canonIP from the upstream firewall (1-click rollback).
func (fc *FirewallConnector) UnblockIP(ctx context.Context, rawIP string) (FirewallActionReceipt, error) {
	now := time.Now().UTC()
	receipt := FirewallActionReceipt{
		Vendor:     fc.cfg.Vendor,
		Action:     "unblock_ip",
		IP:         strings.TrimSpace(rawIP),
		AliasOrTag: fc.cfg.AliasOrTag,
		Timestamp:  now.Format(time.RFC3339),
	}
	parsed := net.ParseIP(receipt.IP)
	if parsed == nil {
		receipt.Error = "invalid ip address"
		return receipt, fmt.Errorf("invalid ip address %q", rawIP)
	}
	canonIP := parsed.String()
	receipt.IP = canonIP

	status, err := fc.dispatch(ctx, false, canonIP)
	receipt.HTTPStatus = status
	if err != nil {
		receipt.Error = RedactSecrets(err.Error())
		return receipt, err
	}
	receipt.Executed = true

	fc.mu.Lock()
	delete(fc.leases, canonIP)
	fc.mu.Unlock()
	return receipt, nil
}

// ExpireLeases automatically rolls back any firewall blocks whose TTL has elapsed.
func (fc *FirewallConnector) ExpireLeases(ctx context.Context, now time.Time) []FirewallActionReceipt {
	fc.mu.Lock()
	var due []string
	for ip, l := range fc.leases {
		if !now.Before(l.expiresAt) {
			due = append(due, ip)
		}
	}
	fc.mu.Unlock()

	var receipts []FirewallActionReceipt
	for _, ip := range due {
		r, _ := fc.UnblockIP(ctx, ip)
		receipts = append(receipts, r)
	}
	return receipts
}

func (fc *FirewallConnector) dispatch(ctx context.Context, block bool, ip string) (int, error) {
	reqCtx, cancel := context.WithTimeout(ctx, fc.cfg.RequestTimeout)
	defer cancel()

	var (
		req *http.Request
		err error
	)

	switch fc.cfg.Vendor {
	case FirewallOPNsense:
		verb := "add"
		if !block {
			verb = "delete"
		}
		endpoint := fmt.Sprintf("%s/api/firewall/alias_util/%s/%s", fc.cfg.BaseURL, verb, url.PathEscape(fc.cfg.AliasOrTag))
		body, _ := json.Marshal(map[string]string{"address": ip})
		req, err = http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.SetBasicAuth(fc.cfg.APIKey, fc.cfg.APISecret)
		}

	case FirewallPfSense:
		method := http.MethodPost
		endpoint := fmt.Sprintf("%s/api/v2/firewall/alias/entry", fc.cfg.BaseURL)
		if !block {
			method = http.MethodDelete
		}
		body, _ := json.Marshal(map[string]string{"alias": fc.cfg.AliasOrTag, "address": ip})
		req, err = http.NewRequestWithContext(reqCtx, method, endpoint, bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-API-Key", fc.cfg.APIKey)
		}

	case FirewallPaloAlto:
		opTag := "register"
		if !block {
			opTag = "unregister"
		}
		xmlCmd := fmt.Sprintf(
			`<uid-message><version>2.0</version><type>update</type><payload><%s><entry ip="%s"><tag><member>%s</member></tag></entry></%s></payload></uid-message>`,
			opTag, ip, fc.cfg.AliasOrTag, opTag,
		)
		form := url.Values{}
		form.Set("type", "user-id")
		form.Set("cmd", xmlCmd)
		req, err = http.NewRequestWithContext(reqCtx, http.MethodPost, fc.cfg.BaseURL+"/api/", strings.NewReader(form.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-PAN-KEY", fc.cfg.APIKey)
		}

	case FirewallFortiGate:
		actionPath := "add_users"
		if !block {
			actionPath = "clear_users"
		}
		endpoint := fmt.Sprintf("%s/api/v2/monitor/user/banned/%s", fc.cfg.BaseURL, actionPath)
		body, _ := json.Marshal(map[string]any{"ip_addresses": []string{ip}, "expiry": int(fc.cfg.DefaultLease.Seconds())})
		req, err = http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+fc.cfg.APIKey)
		}
	}

	if err != nil {
		return 0, fmt.Errorf("build firewall api request: %w", err)
	}
	resp, err := fc.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("firewall api request failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("firewall api returned status %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

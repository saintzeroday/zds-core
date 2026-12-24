package hashicorp

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/vault"
)

func init() {
	vault.Register("hashicorp", func(cfg vault.VaultConfig) (vault.VaultProvider, error) {
		return New(cfg)
	})
}

// Provider implements vault.VaultProvider for HashiCorp Vault (KV v2).
type Provider struct {
	address   string
	token     string
	namespace string
	mount     string
	client    *http.Client
}

// New creates a HashiCorp Vault provider.
func New(cfg vault.VaultConfig) (*Provider, error) {
	if cfg.Address == "" {
		return nil, fmt.Errorf("hashicorp vault address is required")
	}
	if cfg.Token == "" {
		return nil, fmt.Errorf("hashicorp vault token is required")
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if cfg.InsecureTLS {
		transport.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec
	}

	return &Provider{
		address:   strings.TrimRight(cfg.Address, "/"),
		token:     cfg.Token,
		namespace: cfg.Namespace,
		mount:     "secret",
		client: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
		},
	}, nil
}

// Name returns "hashicorp".
func (p *Provider) Name() string { return "hashicorp" }

// kvResponse is the Vault KV v2 read response.
type kvResponse struct {
	Data struct {
		Data map[string]interface{} `json:"data"`
	} `json:"data"`
}

// listResponse is the Vault LIST response.
type listResponse struct {
	Data struct {
		Keys []string `json:"keys"`
	} `json:"data"`
}

// GetCredential reads a credential from Vault KV v2.
func (p *Provider) GetCredential(path string) (*vault.Credential, error) {
	url := fmt.Sprintf("%s/v1/%s/data/%s", p.address, p.mount, strings.TrimPrefix(path, "/"))

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	p.setHeaders(req)

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("vault request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("vault returned %d: %s", resp.StatusCode, string(body))
	}

	var kv kvResponse
	if err := json.NewDecoder(resp.Body).Decode(&kv); err != nil {
		return nil, fmt.Errorf("decoding vault response: %w", err)
	}

	cred := &vault.Credential{
		Source: "hashicorp",
	}
	if v, ok := kv.Data.Data["username"].(string); ok {
		cred.Username = v
	}
	if v, ok := kv.Data.Data["password"].(string); ok {
		cred.Password = v
	}
	if v, ok := kv.Data.Data["domain"].(string); ok {
		cred.Domain = v
	}
	if v, ok := kv.Data.Data["expires_at"].(string); ok {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			cred.ExpiresAt = t
		}
	}

	return cred, nil
}

// ListCredentials lists paths under the given prefix.
func (p *Provider) ListCredentials(prefix string) ([]string, error) {
	url := fmt.Sprintf("%s/v1/%s/metadata/%s", p.address, p.mount, strings.TrimPrefix(prefix, "/"))

	req, err := http.NewRequest("LIST", url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	p.setHeaders(req)

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("vault list request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("vault returned %d: %s", resp.StatusCode, string(body))
	}

	var lr listResponse
	if err := json.NewDecoder(resp.Body).Decode(&lr); err != nil {
		return nil, fmt.Errorf("decoding vault list response: %w", err)
	}

	return lr.Data.Keys, nil
}

func (p *Provider) setHeaders(req *http.Request) {
	req.Header.Set("X-Vault-Token", p.token)
	if p.namespace != "" {
		req.Header.Set("X-Vault-Namespace", p.namespace)
	}
}

package cyberark

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/vault"
)

func init() {
	vault.Register("cyberark", func(cfg vault.VaultConfig) (vault.VaultProvider, error) {
		return New(cfg)
	})
}

// Provider implements vault.VaultProvider for CyberArk CCP.
type Provider struct {
	address string
	appID   string
	client  *http.Client
}

// New creates a CyberArk CCP provider.
func New(cfg vault.VaultConfig) (*Provider, error) {
	if cfg.Address == "" {
		return nil, fmt.Errorf("cyberark address is required")
	}
	if cfg.Token == "" {
		return nil, fmt.Errorf("cyberark app id is required (pass via --vault-token)")
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if cfg.InsecureTLS {
		transport.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec
	}

	return &Provider{
		address: strings.TrimRight(cfg.Address, "/"),
		appID:   cfg.Token,
		client: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
		},
	}, nil
}

// Name returns "cyberark".
func (p *Provider) Name() string { return "cyberark" }

// ccpResponse is the CyberArk CCP account response.
type ccpResponse struct {
	Content    string            `json:"Content"`
	UserName   string            `json:"UserName"`
	Address    string            `json:"Address"`
	Safe       string            `json:"Safe"`
	Name       string            `json:"Name"`
	PolicyID   string            `json:"PolicyID"`
	Properties map[string]string `json:"Properties"`
}

// GetCredential reads a credential from CyberArk CCP.
// The path format is "safe/object" (e.g. "WinCreds/DC01-Admin").
func (p *Provider) GetCredential(path string) (*vault.Credential, error) {
	parts := strings.SplitN(path, "/", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("cyberark path must be in format 'safe/object', got %q", path)
	}
	safe, object := parts[0], parts[1]

	u := fmt.Sprintf("%s/AIMWebService/api/Accounts?AppID=%s&Safe=%s&Object=%s",
		p.address,
		url.QueryEscape(p.appID),
		url.QueryEscape(safe),
		url.QueryEscape(object),
	)

	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cyberark request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("cyberark returned %d: %s", resp.StatusCode, string(body))
	}

	var ccp ccpResponse
	if err := json.NewDecoder(resp.Body).Decode(&ccp); err != nil {
		return nil, fmt.Errorf("decoding cyberark response: %w", err)
	}

	cred := &vault.Credential{
		Username: ccp.UserName,
		Password: ccp.Content,
		Source:   "cyberark",
	}
	if ccp.Address != "" {
		cred.Domain = ccp.Address
	}

	return cred, nil
}

// ListCredentials is not supported by CyberArk CCP.
func (p *Provider) ListCredentials(prefix string) ([]string, error) {
	return nil, fmt.Errorf("cyberark ccp does not support listing credentials")
}

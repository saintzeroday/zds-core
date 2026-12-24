package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// graphHost is the only host the bearer token may ever be sent to.
	graphHost         = "graph.microsoft.com"
	maxGraphBodyBytes = 8 << 20
	// graphBaseURL is the Microsoft Graph v1.0 root. It must end in "/".
	graphBaseURL = "https://graph.microsoft.com/v1.0/"
)

// GraphClient is a lightweight Microsoft Graph API client using raw HTTP.
type GraphClient struct {
	httpClient   *http.Client
	baseURL      string // API root, always ends in "/"
	allowedHost  string // only host Get() will attach the bearer token to
	tenantID     string
	clientID     string
	clientSecret string

	mu          sync.Mutex
	accessToken string
	tokenExpiry time.Time
}

// NewGraphClient creates a new Graph API client for the given tenant.
func NewGraphClient(tenantID, clientID, clientSecret string) *GraphClient {
	return &GraphClient{
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		baseURL:      graphBaseURL,
		allowedHost:  graphHost,
		tenantID:     tenantID,
		clientID:     clientID,
		clientSecret: clientSecret,
	}
}

// tokenResponse is the OAuth2 token endpoint response.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	TokenType   string `json:"token_type"`
}

// Authenticate obtains an access token via OAuth2 client credentials flow.
func (c *GraphClient) Authenticate() error {
	return c.AuthenticateContext(context.Background())
}

func (c *GraphClient) AuthenticateContext(ctx context.Context) error {
	if c.tenantID == "" || strings.ContainsAny(c.tenantID, "/\\?#@:%") || c.tenantID == "." || c.tenantID == ".." {
		return fmt.Errorf("invalid tenant identifier")
	}
	tokenURL := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", c.tenantID)

	data := url.Values{
		"client_id":     {c.clientID},
		"client_secret": {c.clientSecret},
		"scope":         {"https://graph.microsoft.com/.default"},
		"grant_type":    {"client_credentials"},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(data.Encode()))
	if err != nil {
		return fmt.Errorf("creating token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.do(req)
	if err != nil {
		return graphRequestError{err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("token request returned status %d", resp.StatusCode)
	}

	body, err := readGraphBody(resp.Body, 1<<20)
	if err != nil {
		return err
	}
	var tok tokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return fmt.Errorf("invalid token response")
	}

	if tok.AccessToken == "" || !strings.EqualFold(tok.TokenType, "Bearer") || tok.ExpiresIn <= 0 || int64(tok.ExpiresIn) > int64((1<<63-1)/time.Second) {
		return fmt.Errorf("incomplete or invalid token response")
	}
	c.mu.Lock()
	c.accessToken = tok.AccessToken
	c.tokenExpiry = time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second)
	c.mu.Unlock()

	return nil
}

// checkEndpoint refuses any endpoint that is not an absolute https URL on the
// pinned Graph host. Get accepts absolute URLs so it can follow the
// @odata.nextLink Graph returns for a paged collection, and that link is
// server-controlled: without this pin a hostile or hijacked responder could
// hand back a nextLink on its own host and be sent the tenant's bearer token.
func (c *GraphClient) checkEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("invalid graph endpoint")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("refusing graph endpoint: https is required")
	}
	allowed := c.allowedHost
	if allowed == "" {
		allowed = graphHost
	}
	if !strings.EqualFold(u.Host, allowed) || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return fmt.Errorf("refusing graph endpoint outside the approved HTTPS authority")
	}
	return nil
}

// resolve turns a relative Graph path into an absolute URL against the client's
// API root. Absolute URLs (an @odata.nextLink) are returned unchanged.
func (c *GraphClient) resolve(path string) string {
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path
	}
	base := c.baseURL
	if base == "" {
		base = graphBaseURL
	}
	return base + strings.TrimPrefix(path, "/")
}

// Get performs an authenticated GET request to a Graph API endpoint. The
// endpoint must be an absolute URL on the pinned Graph host.
func (c *GraphClient) Get(endpoint string) ([]byte, error) {
	return c.GetContext(context.Background(), endpoint)
}

func (c *GraphClient) GetContext(ctx context.Context, endpoint string) ([]byte, error) {
	if err := c.checkEndpoint(endpoint); err != nil {
		return nil, err
	}

	c.mu.Lock()
	token := c.accessToken
	c.mu.Unlock()

	if token == "" {
		return nil, fmt.Errorf("not authenticated, call Authenticate() first")
	}

	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid graph request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := c.do(req)
	if err != nil {
		return nil, graphRequestError{err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("graph api returned status %d", resp.StatusCode)
	}
	return readGraphBody(resp.Body, maxGraphBodyBytes)
}

// Refuse redirects for both OAuth POSTs and Graph GETs. Checking the initial
// URL alone cannot prevent 307/308 redirects from forwarding client secrets.
func (c *GraphClient) do(req *http.Request) (*http.Response, error) {
	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client.Do(req)
}

type graphRequestError struct{ cause error }

func (e graphRequestError) Error() string { return "graph request failed" }
func (e graphRequestError) Unwrap() error { return e.cause }

func readGraphBody(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, graphRequestError{err}
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("graph response byte budget exceeded")
	}
	return data, nil
}

package malcolm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"time"
)

var ErrNotConfigured = errors.New("local Malcolm connection is not configured")

type Config struct{ URL, Username, Password, CAFile string }
type Client struct {
	base               *url.URL
	http               *http.Client
	username, password string
}
type Status struct {
	Version string `json:"version"`
	// Ready reflects upstream indexing services, not sensor coverage or whether
	// every offline PCAP worker has subscribed to capture notifications.
	Ready bool `json:"ready"`
}

// FromEnv reads operator-owned runtime configuration only. Browsers cannot
// change endpoints, trust roots or credentials. Secrets never appear in errors.
func FromEnv() (*Client, error) {
	return NewClient(Config{URL: os.Getenv("ZDS_MALCOLM_URL"), Username: os.Getenv("ZDS_MALCOLM_USERNAME"), Password: os.Getenv("ZDS_MALCOLM_PASSWORD"), CAFile: os.Getenv("ZDS_MALCOLM_CA_FILE")})
}

func NewClient(c Config) (*Client, error) {
	if c.URL == "" {
		return nil, ErrNotConfigured
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return nil, errors.New("invalid local Malcolm URL")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !ip.IsLoopback() || ip.Zone() != "" || u.Scheme != "https" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("Malcolm URL must be an HTTPS loopback IP without credentials or a path")
	}
	if (c.Username == "") != (c.Password == "") {
		return nil, errors.New("both Malcolm username and password are required")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		f, e := os.Open(c.CAFile)
		if e != nil {
			return nil, errors.New("cannot read Malcolm CA certificate")
		}
		b, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		f.Close()
		if e != nil || len(b) > 1<<20 {
			return nil, errors.New("invalid Malcolm CA certificate")
		}
		pool, e := x509.SystemCertPool()
		if e != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New("invalid Malcolm CA certificate")
		}
		tlsConfig.RootCAs = pool
	}
	u.Path = ""
	tr := &http.Transport{Proxy: nil, TLSClientConfig: tlsConfig, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 32 << 10, DisableCompression: true}
	return &Client{base: u, http: &http.Client{Timeout: 20 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, username: c.Username, password: c.Password}, nil
}
func (c *Client) Close()      { c.http.CloseIdleConnections() }
func (c *Client) URL() string { return c.base.String() }

func (c *Client) get(ctx context.Context, path string, query url.Values) ([]byte, error) {
	u := *c.base
	u.Path = path
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid Malcolm request")
	}
	req.Header.Set("Accept", "application/json")
	if c.username != "" {
		req.SetBasicAuth(c.username, c.password)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("cannot reach local Malcolm; check service, TLS trust and credentials")
	}
	defer resp.Body.Close()
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || media != "application/json" {
		return nil, errors.New("local Malcolm refused the request or returned non-JSON data")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxBytes+1))
	if err != nil || len(b) > MaxBytes {
		return nil, errors.New("Malcolm response exceeds limit or could not be read")
	}
	return b, nil
}

func (c *Client) Status(ctx context.Context) (Status, error) {
	var s Status
	b, e := c.get(ctx, "/mapi/version", nil)
	if e != nil {
		return s, e
	}
	if e = validateJSON(b); e != nil {
		return s, e
	}
	var v struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(b, &v) != nil || v.Version == "" || len(v.Version) > 80 {
		return s, errors.New("invalid Malcolm version response")
	}
	s.Version = v.Version
	b, e = c.get(ctx, "/mapi/ready", nil)
	if e != nil {
		return s, e
	}
	if e = validateJSON(b); e != nil {
		return s, e
	}
	var ready map[string]bool
	if json.Unmarshal(b, &ready) != nil {
		return s, errors.New("invalid Malcolm readiness response")
	}
	s.Ready = ready["opensearch"] && ready["pcap_monitor"] && ready["logstash_lumberjack"] && ready["logstash_pipelines"]
	return s, nil
}

// Lookup retrieves one complete bounded page. Direction is explicit because
// Malcolm combines different filter fields with AND, not OR.
func (c *Client) Lookup(ctx context.Context, ip, direction, from, to string) ([]byte, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return nil, errors.New("invalid selected asset IP")
	}
	if direction != "source" && direction != "destination" {
		return nil, errors.New("choose source or destination traffic")
	}
	start, e1 := time.Parse(time.RFC3339, from)
	end, e2 := time.Parse(time.RFC3339, to)
	if e1 != nil || e2 != nil || !end.After(start) || end.Sub(start) > 24*time.Hour {
		return nil, errors.New("choose an RFC3339 UTC time range of at most 24 hours")
	}
	filter, _ := json.Marshal(map[string]string{direction + ".ip": addr.Unmap().String()})
	q := url.Values{"filter": {string(filter)}, "from": {start.UTC().Format(time.RFC3339)}, "to": {end.UTC().Format(time.RFC3339)}, "limit": {"500"}, "offset": {"0"}, "track_total_hits": {"true"}, "doctype": {"network"}}
	b, err := c.get(ctx, "/mapi/document", q)
	if err != nil {
		return nil, err
	}
	batch, err := Parse(b)
	if err != nil {
		return nil, err
	}
	for _, d := range batch.Documents {
		if !d.MatchesIP(ip) || (direction == "source" && d.SourceIP != addr.Unmap().String()) || (direction == "destination" && d.DestinationIP != addr.Unmap().String()) {
			return nil, errors.New("Malcolm returned documents outside the selected asset filter")
		}
	}
	return b, nil
}

package sentinelone

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/saintzeroday/zds-core/edr"
)

// Compile-time guarantee that Provider supports the optional isolation capability.
var _ edr.EndpointIsolator = (*Provider)(nil)

// IsolateEndpoint implements edr.EndpointIsolator. It disconnects (isolates) a
// SentinelOne agent from the network. externalID is the agent ID.
//
// POST /web/api/v2.1/agents/actions/disconnect  body: {"filter":{"ids":["<id>"]}}
func (p *Provider) IsolateEndpoint(externalID string) error {
	if externalID == "" {
		return fmt.Errorf("sentinelone: empty agent id")
	}
	payload := map[string]any{"filter": map[string]any{"ids": []string{externalID}}}
	if _, err := p.doPost("/web/api/v2.1/agents/actions/disconnect", payload); err != nil {
		return fmt.Errorf("sentinelone isolate agent %s: %w", externalID, err)
	}
	return nil
}

// doPost issues an authenticated POST with a JSON body, mirroring doGet's auth
// scheme (the SentinelOne "APIToken" header).
func (p *Provider) doPost(path string, payload any) ([]byte, error) {
	buf, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling payload: %w", err)
	}
	req, err := http.NewRequest("POST", p.baseURL+path, bytes.NewReader(buf))
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", "APIToken "+p.apiToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("api error (status %d): %s", resp.StatusCode, body)
	}
	return body, nil
}

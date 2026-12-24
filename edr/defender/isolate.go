package defender

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/saintzeroday/zds-core/edr"
)

// Compile-time guarantee that Provider supports the optional isolation capability.
var _ edr.EndpointIsolator = (*Provider)(nil)

// IsolateEndpoint implements edr.EndpointIsolator. It network-isolates a
// Defender machine. externalID is the machine ID.
//
// POST /api/machines/{id}/isolate  body: {"Comment":"...","IsolationType":"Full"}
func (p *Provider) IsolateEndpoint(externalID string) error {
	if externalID == "" {
		return fmt.Errorf("defender: empty machine id")
	}
	payload := map[string]string{
		"Comment":       "Isolated by ZDS Core workflow",
		"IsolationType": "Full",
	}
	url := fmt.Sprintf("%s/api/machines/%s/isolate", p.baseURL, externalID)
	if _, err := p.doPost(url, payload); err != nil {
		return fmt.Errorf("defender isolate machine %s: %w", externalID, err)
	}
	return nil
}

// doPost issues an authenticated POST with a JSON body, mirroring doGet's token
// refresh and Bearer auth. A Defender machine action returns 201 Created.
func (p *Provider) doPost(fullURL string, payload any) ([]byte, error) {
	if p.token == "" || time.Now().After(p.tokenExpiry) {
		if err := p.Authenticate(); err != nil {
			return nil, err
		}
	}

	buf, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling payload: %w", err)
	}
	req, err := http.NewRequest("POST", fullURL, bytes.NewReader(buf))
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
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
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("api error (status %d): %s", resp.StatusCode, body)
	}
	return body, nil
}

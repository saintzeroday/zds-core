package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// WebhookClient sends alerts to a generic webhook URL.
type WebhookClient struct {
	client *http.Client
}

// NewWebhookClient returns an SSRF-safe webhook client with a 30-second timeout.
func NewWebhookClient() *WebhookClient {
	return NewWebhookClientWithHTTP(defaultOutboundClient())
}

// NewWebhookClientWithHTTP returns a webhook client using the supplied *http.Client.
func NewWebhookClientWithHTTP(c *http.Client) *WebhookClient {
	if c == nil {
		c = defaultOutboundClient()
	}
	return &WebhookClient{client: c}
}

// SendAlert posts a JSON alert to the configured webhook URL.
func (c *WebhookClient) SendAlert(intg *Integration, msg AlertMessage) (*SyncResult, error) {
	url := intg.Config["url"]
	if url == "" {
		return nil, fmt.Errorf("webhook integration %q missing 'url' config", intg.Name)
	}

	payload := map[string]string{
		"title":    msg.Title,
		"severity": msg.Severity,
		"details":  msg.Details,
		"source":   "zds-core",
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling payload: %w", err)
	}

	resp, err := c.client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return &SyncResult{
			IntegrationID: intg.ID,
			Action:        "send_alert",
			Success:       false,
			Error:         err.Error(),
			Timestamp:     time.Now(),
		}, err
	}
	defer resp.Body.Close()

	success := resp.StatusCode >= 200 && resp.StatusCode < 300
	result := &SyncResult{
		IntegrationID: intg.ID,
		Action:        "send_alert",
		Success:       success,
		Timestamp:     time.Now(),
	}
	if !success {
		result.Error = fmt.Sprintf("webhook returned HTTP %d", resp.StatusCode)
	}
	return result, nil
}

// TestConnection sends a test payload to the webhook URL.
func (c *WebhookClient) TestConnection(intg *Integration) error {
	url := intg.Config["url"]
	if url == "" {
		return fmt.Errorf("webhook integration %q missing 'url' config", intg.Name)
	}

	payload := map[string]string{
		"title":  "ZDS Core Connection Test",
		"source": "zds-core",
		"type":   "test",
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshaling payload: %w", err)
	}

	resp, err := c.client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

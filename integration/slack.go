package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// SlackClient defines the interface for sending Slack alerts.
type SlackClient interface {
	SendAlert(intg *Integration, msg AlertMessage) (*SyncResult, error)
	TestConnection(intg *Integration) error
}

// NewSlackClient returns an SSRF-safe webhook-based Slack client.
func NewSlackClient() SlackClient {
	return NewSlackClientWithHTTP(defaultOutboundClient())
}

// NewSlackClientWithHTTP returns a Slack client using the supplied *http.Client.
func NewSlackClientWithHTTP(c *http.Client) SlackClient {
	if c == nil {
		c = defaultOutboundClient()
	}
	return &slackWebhookClient{client: c}
}

type slackWebhookClient struct {
	client *http.Client
}

// ValidateSlackConfig checks that required Slack config fields are present.
func ValidateSlackConfig(config map[string]string) error {
	if config["webhook_url"] == "" {
		return fmt.Errorf("slack config missing required field: webhook_url")
	}
	if !strings.HasPrefix(config["webhook_url"], "https://") {
		return fmt.Errorf("slack webhook_url must use https")
	}
	return nil
}

// SlackSeverityToColor maps ZDS severity levels to Slack attachment colors.
func SlackSeverityToColor(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "#d10000"
	case "high":
		return "#ff8800"
	case "medium":
		return "#ffcc00"
	case "low":
		return "#36a64f"
	default:
		return "#808080"
	}
}

// SendAlert posts an alert message to the integration's Slack webhook and returns the sync result.
func (c *slackWebhookClient) SendAlert(intg *Integration, msg AlertMessage) (*SyncResult, error) {
	if err := ValidateSlackConfig(intg.Config); err != nil {
		return &SyncResult{
			IntegrationID: intg.ID,
			Action:        "send_alert",
			Success:       false,
			Error:         err.Error(),
			Timestamp:     time.Now(),
		}, err
	}

	color := SlackSeverityToColor(msg.Severity)
	payload := map[string]interface{}{
		"attachments": []map[string]interface{}{
			{
				"color": color,
				"title": msg.Title,
				"text":  msg.Details,
				"fields": []map[string]string{
					{"title": "Severity", "value": msg.Severity, "short": "true"},
				},
			},
		},
	}

	if msg.URL != "" {
		atts := payload["attachments"].([]map[string]interface{})
		atts[0]["title_link"] = msg.URL
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling slack payload: %w", err)
	}

	resp, err := c.client.Post(intg.Config["webhook_url"], "application/json", bytes.NewReader(body))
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

	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("slack webhook returned status %d", resp.StatusCode)
		return &SyncResult{
			IntegrationID: intg.ID,
			Action:        "send_alert",
			Success:       false,
			Error:         err.Error(),
			Timestamp:     time.Now(),
		}, err
	}

	return &SyncResult{
		IntegrationID: intg.ID,
		Action:        "send_alert",
		Success:       true,
		Timestamp:     time.Now(),
	}, nil
}

// TestConnection verifies the Slack webhook is reachable and valid.
func (c *slackWebhookClient) TestConnection(intg *Integration) error {
	if err := ValidateSlackConfig(intg.Config); err != nil {
		return err
	}

	payload := map[string]string{"text": "ZDS connection test"}
	body, _ := json.Marshal(payload)

	resp, err := c.client.Post(intg.Config["webhook_url"], "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("slack connection test failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("slack connection test returned status %d", resp.StatusCode)
	}
	return nil
}

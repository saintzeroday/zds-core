// actions.go implements real action executors for workflow steps.
//
// Each action type (notify, create_ticket, isolate_host, deploy_patch, run_scan,
// webhook) has a corresponding struct that implements ActionExecutor. These are
// wired together via DefaultRegistry() which creates the full executor set.
//
// Design principles:
//   - Graceful degradation: if a provider/client is nil, the action logs intent
//     without failing. This lets workflows run in environments where not all
//     integrations are configured.
//   - SSRF protection: WebhookAction validates URLs and blocks requests to
//     private/loopback/link-local addresses (isPrivateHost checks DNS resolution)
//   - Thread safety: ActionRegistry uses RWMutex for concurrent executor lookups
//
// The registry pattern decouples the workflow engine from specific integrations.
// New action types can be added by implementing ActionExecutor and registering
// with the registry.
package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/edr"
	"github.com/saintzeroday/zds-core/integration"
	"github.com/saintzeroday/zds-core/internal/netsec"
	"github.com/saintzeroday/zds-core/model"
)

// ActionConfig holds the configuration and context for executing an action.
type ActionConfig struct {
	// Durable engine identities, assigned after persistence; never tool input.
	ExecutionID int64
	WorkflowID  int64
	// Config is the step-level key/value configuration from WorkflowStep.Config.
	Config map[string]string
	// TriggerEvent is the event that triggered the workflow.
	TriggerEvent string
	// TenantID is the tenant running the workflow.
	TenantID int64
	// WorkflowName is the name of the parent workflow.
	WorkflowName string
	// StepName is the name of this step.
	StepName string
}

// ActionResult holds the outcome of executing an action.
type ActionResult struct {
	// Output is a human-readable summary of what happened.
	Output string
	// ExternalID is an optional identifier from the external system (e.g. Jira ticket key).
	ExternalID string
}

// ActionExecutor runs a single workflow action type.
type ActionExecutor interface {
	Execute(ctx context.Context, cfg ActionConfig) (*ActionResult, error)
}

// ActionRegistry maps action type strings to their executors.
type ActionRegistry struct {
	mu        sync.RWMutex
	executors map[string]ActionExecutor
}

// NewActionRegistry creates an empty registry.
func NewActionRegistry() *ActionRegistry {
	return &ActionRegistry{
		executors: make(map[string]ActionExecutor),
	}
}

// Register adds an executor for the given action type.
func (r *ActionRegistry) Register(actionType string, executor ActionExecutor) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.executors[actionType] = executor
}

// Get returns the executor for the given action type, or nil if not registered.
func (r *ActionRegistry) Get(actionType string) ActionExecutor {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.executors[actionType]
}

// PatchStore defines the patch persistence operations that workflow actions need.
type PatchStore interface {
	GetPatchEntryByKB(tenantID int64, kb string) (*model.PatchEntry, error)
	InsertPatchDeployment(d *model.PatchDeployment) (int64, error)
	UpdatePatchStatus(id int64, status string) error
}

// DefaultRegistry returns a registry with all built-in action executors.
// The patchStore and edrProvider parameters are optional; when nil the
// corresponding actions gracefully degrade to logging intent.
func DefaultRegistry(slack integration.SlackClient, jira integration.JiraClient, httpClient *http.Client, patchStore PatchStore, edrProvider edr.EDRProvider) *ActionRegistry {
	reg := NewActionRegistry()
	reg.Register("notify", &SendSlackAction{Client: slack})
	reg.Register("create_ticket", &CreateJiraTicketAction{Client: jira})
	reg.Register("isolate_host", &IsolateHostAction{Provider: edrProvider})
	reg.Register("deploy_patch", &DeployPatchAction{Store: patchStore})
	reg.Register("run_scan", &RunScanAction{})
	// Pass httpClient through without replacing nil so WebhookAction uses netsec.NewSafeClient by default.
	reg.Register("webhook", &WebhookAction{HTTPClient: httpClient})
	return reg
}

// SendSlackAction sends alerts via a Slack webhook integration.
type SendSlackAction struct {
	Client      integration.SlackClient
	Integration *integration.Integration
}

// Execute posts the configured alert message to Slack and returns the result.
func (a *SendSlackAction) Execute(ctx context.Context, cfg ActionConfig) (*ActionResult, error) {
	if a.Client == nil {
		return nil, fmt.Errorf("slack client not configured")
	}

	intg := a.Integration
	if intg == nil {
		webhookURL := cfg.Config["webhook_url"]
		if webhookURL == "" {
			return nil, fmt.Errorf("slack webhook_url not configured")
		}
		intg = &integration.Integration{
			Provider: "slack",
			Enabled:  true,
			Config: map[string]string{
				"webhook_url": webhookURL,
			},
		}
	}

	msg := integration.AlertMessage{
		Title:    fmt.Sprintf("[%s] %s", cfg.WorkflowName, cfg.StepName),
		Severity: cfg.Config["severity"],
		Details:  fmt.Sprintf("Workflow triggered by: %s", cfg.TriggerEvent),
	}
	if msg.Severity == "" {
		msg.Severity = "medium"
	}
	if cfg.Config["message"] != "" {
		msg.Details = cfg.Config["message"]
	}

	result, err := a.Client.SendAlert(intg, msg)
	if err != nil {
		return nil, fmt.Errorf("slack send failed: %w", err)
	}
	if !result.Success {
		return nil, fmt.Errorf("slack send failed: %s", result.Error)
	}

	return &ActionResult{
		Output: fmt.Sprintf("slack alert sent to %s", cfg.Config["channel"]),
	}, nil
}

// CreateJiraTicketAction creates a Jira ticket via the integration client.
type CreateJiraTicketAction struct {
	Client      integration.JiraClient
	Integration *integration.Integration
}

// Execute creates a Jira ticket from the action config and returns the result.
func (a *CreateJiraTicketAction) Execute(ctx context.Context, cfg ActionConfig) (*ActionResult, error) {
	if a.Client == nil {
		return nil, fmt.Errorf("jira client not configured")
	}

	intg := a.Integration
	if intg == nil {
		url := cfg.Config["jira_url"]
		project := cfg.Config["project"]
		token := cfg.Config["token"]
		if url == "" || project == "" || token == "" {
			return nil, fmt.Errorf("jira config incomplete: url, project, and token required")
		}
		intg = &integration.Integration{
			Provider: "jira",
			Enabled:  true,
			Config: map[string]string{
				"url":     url,
				"project": project,
				"token":   token,
				"email":   cfg.Config["email"],
			},
		}
	}

	title := fmt.Sprintf("[ZDS] %s - %s", cfg.WorkflowName, cfg.StepName)
	description := fmt.Sprintf("Automated ticket from workflow.\nTrigger: %s\nTenant: %d", cfg.TriggerEvent, cfg.TenantID)
	severity := cfg.Config["priority"]
	if severity == "" {
		severity = "medium"
	}

	result, err := a.Client.CreateTicket(intg, title, description, severity)
	if err != nil {
		return nil, fmt.Errorf("jira ticket creation failed: %w", err)
	}
	if !result.Success {
		return nil, fmt.Errorf("jira ticket creation failed: %s", result.Error)
	}

	return &ActionResult{
		Output:     fmt.Sprintf("jira ticket created: %s", result.ExternalID),
		ExternalID: result.ExternalID,
	}, nil
}

// IsolateHostAction calls an EDR provider to isolate a host. If no provider
// is configured, it logs the intent without taking action.
type IsolateHostAction struct {
	// Provider is the EDR provider to use for isolation. Optional; when nil
	// the action logs intent without taking action.
	Provider edr.EDRProvider
}

// Execute isolates the target host via the configured EDR provider, or logs intent if none.
func (a *IsolateHostAction) Execute(ctx context.Context, cfg ActionConfig) (*ActionResult, error) {
	host := cfg.Config["host"]
	if host == "" {
		host = cfg.Config["ip"]
	}
	if host == "" {
		return nil, fmt.Errorf("isolate_host requires host or ip in config")
	}

	if a.Provider == nil {
		return &ActionResult{
			Output: fmt.Sprintf("host isolation requested for %s (no edr provider configured)", host),
		}, nil
	}

	// Isolation is an optional provider capability. If this provider doesn't
	// implement it, degrade to logging intent rather than failing the workflow.
	isolator, ok := a.Provider.(edr.EndpointIsolator)
	if !ok {
		return &ActionResult{
			Output: fmt.Sprintf("host isolation requested for %s via %s (provider lacks isolate capability)", host, a.Provider.Name()),
		}, nil
	}

	// Resolve the host/IP to the provider's native endpoint ID. The provider
	// speaks in external IDs (agent/device/machine), not hostnames.
	externalID, err := a.resolveEndpointID(host)
	if err != nil {
		return nil, fmt.Errorf("isolate_host: %w", err)
	}
	if externalID == "" {
		return &ActionResult{
			Output: fmt.Sprintf("host isolation skipped: %s not found in %s inventory", host, a.Provider.Name()),
		}, nil
	}

	if err := isolator.IsolateEndpoint(externalID); err != nil {
		return nil, fmt.Errorf("isolate_host: %s isolation failed for %s (%s): %w", a.Provider.Name(), host, externalID, err)
	}
	return &ActionResult{
		Output:     fmt.Sprintf("host %s isolated via %s (endpoint %s)", host, a.Provider.Name(), externalID),
		ExternalID: externalID,
	}, nil
}

// resolveEndpointID looks up the provider's native endpoint ID for a host by
// matching the hostname or IP (case-insensitive) against the endpoint
// inventory. Returns an empty string with no error when the host is not found.
func (a *IsolateHostAction) resolveEndpointID(host string) (string, error) {
	const pageSize = 100
	for offset := 0; ; offset += pageSize {
		endpoints, total, err := a.Provider.ListEndpoints(pageSize, offset)
		if err != nil {
			return "", fmt.Errorf("listing endpoints: %w", err)
		}
		for _, ep := range endpoints {
			if strings.EqualFold(ep.Hostname, host) || ep.IP == host {
				return ep.ExternalID, nil
			}
		}
		if len(endpoints) == 0 || offset+pageSize >= total {
			return "", nil
		}
	}
}

// DeployPatchAction triggers a patch deployment. When a PatchStore is
// configured, it looks up the patch by KB ID and creates a PatchDeployment
// record. Without a store it logs intent.
type DeployPatchAction struct {
	// Store provides patch persistence. Optional; when nil the action
	// logs intent without creating records.
	Store PatchStore
}

// Execute creates a patch deployment from the action config, or logs intent if no store is set.
func (a *DeployPatchAction) Execute(ctx context.Context, cfg ActionConfig) (*ActionResult, error) {
	patchID := cfg.Config["patch_id"]
	target := cfg.Config["target"]

	// If store is available and we have a KB ID, look up the patch and
	// create a deployment record.
	if a.Store != nil && patchID != "" {
		patch, err := a.Store.GetPatchEntryByKB(cfg.TenantID, patchID)
		if err != nil {
			return nil, fmt.Errorf("looking up patch %s: %w", patchID, err)
		}
		if patch == nil {
			return &ActionResult{
				Output: fmt.Sprintf("patch %s not found in store, deployment logged as intent", patchID),
			}, nil
		}

		var assetID int64
		if aid := cfg.Config["asset_id"]; aid != "" {
			fmt.Sscanf(aid, "%d", &assetID)
		}

		deployment := &model.PatchDeployment{
			TenantID: cfg.TenantID,
			PatchID:  patch.ID,
			AssetID:  assetID,
			Status:   "pending",
		}
		if target != "" {
			deployment.AgentID = target
		}

		deployID, err := a.Store.InsertPatchDeployment(deployment)
		if err != nil {
			return nil, fmt.Errorf("creating patch deployment: %w", err)
		}

		// Mark the patch entry as deployed.
		if err := a.Store.UpdatePatchStatus(patch.ID, "deployed"); err != nil {
			return nil, fmt.Errorf("updating patch status: %w", err)
		}

		return &ActionResult{
			Output:     fmt.Sprintf("patch deployment created: id=%d, patch=%s, status=pending", deployID, patchID),
			ExternalID: fmt.Sprintf("%d", deployID),
		}, nil
	}

	// Graceful degradation: no store or no patch ID, log intent.
	if patchID == "" && target == "" {
		return &ActionResult{
			Output: "patch deployment requested (no specific patch or target)",
		}, nil
	}

	parts := []string{"patch deployment requested"}
	if patchID != "" {
		parts = append(parts, fmt.Sprintf("patch=%s", patchID))
	}
	if target != "" {
		parts = append(parts, fmt.Sprintf("target=%s", target))
	}
	return &ActionResult{
		Output: strings.Join(parts, ", "),
	}, nil
}

// RunScanAction triggers a scan pipeline. Currently logs intent.
type RunScanAction struct{}

// Execute triggers a scan pipeline from the action config and returns the result.
func (a *RunScanAction) Execute(ctx context.Context, cfg ActionConfig) (*ActionResult, error) {
	scanType := cfg.Config["type"]
	if scanType == "" {
		scanType = "vulnerability"
	}
	target := cfg.Config["target"]
	output := fmt.Sprintf("scan requested: type=%s", scanType)
	if target != "" {
		output += fmt.Sprintf(", target=%s", target)
	}
	return &ActionResult{
		Output: output,
	}, nil
}

// WebhookAction sends an HTTP POST to a configured URL with a JSON payload.
type WebhookAction struct {
	HTTPClient           *http.Client
	AllowPrivateNetworks bool // testing only — bypasses SSRF check
}

// Execute sends an HTTP POST with the configured JSON payload and returns the result.
func (a *WebhookAction) Execute(ctx context.Context, cfg ActionConfig) (*ActionResult, error) {
	url := cfg.Config["url"]
	if url == "" {
		return nil, fmt.Errorf("webhook url not configured")
	}
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		return nil, fmt.Errorf("webhook url must use http or https")
	}

	// SSRF protection: block webhooks targeting internal/private networks.
	if !a.AllowPrivateNetworks {
		if err := netsec.ValidatePublicURL(url); err != nil {
			return nil, fmt.Errorf("webhook url must not target private/internal networks: %w", err)
		}
	}

	payload := map[string]string{
		"workflow":      cfg.WorkflowName,
		"step":          cfg.StepName,
		"trigger_event": cfg.TriggerEvent,
		"tenant_id":     fmt.Sprintf("%d", cfg.TenantID),
	}
	// Merge any extra config keys into the payload.
	for k, v := range cfg.Config {
		if k != "url" {
			payload[k] = v
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling webhook payload: %w", err)
	}

	client := a.HTTPClient
	if client == nil {
		if a.AllowPrivateNetworks {
			client = &http.Client{Timeout: 30 * time.Second}
		} else {
			client = netsec.NewSafeClient(30 * time.Second)
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	if cfg.Config["auth_header"] != "" {
		req.Header.Set("Authorization", cfg.Config["auth_header"])
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("webhook request failed: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}

	return &ActionResult{
		Output: fmt.Sprintf("webhook delivered to %s (status %d)", url, resp.StatusCode),
	}, nil
}

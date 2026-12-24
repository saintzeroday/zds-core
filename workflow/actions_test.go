package workflow_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/edr"
	"github.com/saintzeroday/zds-core/integration"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/workflow"
)

// --- mock Slack client ---

type mockSlackClient struct {
	client     *http.Client
	webhookURL string
}

func (c *mockSlackClient) SendAlert(intg *integration.Integration, msg integration.AlertMessage) (*integration.SyncResult, error) {
	url := intg.Config["webhook_url"]
	if url == "" {
		return &integration.SyncResult{Success: false, Error: "no webhook_url"}, nil
	}

	payload := map[string]string{"title": msg.Title, "severity": msg.Severity, "details": msg.Details}
	body, _ := json.Marshal(payload)

	resp, err := c.client.Post(url, "application/json", strings.NewReader(string(body)))
	if err != nil {
		return &integration.SyncResult{Success: false, Error: err.Error(), Timestamp: time.Now()}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return &integration.SyncResult{Success: false, Error: "non-200", Timestamp: time.Now()}, nil
	}
	return &integration.SyncResult{Success: true, Timestamp: time.Now()}, nil
}

func (c *mockSlackClient) TestConnection(intg *integration.Integration) error {
	return nil
}

// --- mock Jira client ---

type mockJiraClient struct {
	client  *http.Client
	baseURL string
}

func (c *mockJiraClient) CreateTicket(intg *integration.Integration, title, description, severity string) (*integration.SyncResult, error) {
	url := strings.TrimRight(intg.Config["url"], "/") + "/rest/api/2/issue"
	payload := map[string]string{"summary": title, "description": description}
	body, _ := json.Marshal(payload)

	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+intg.Config["token"])

	resp, err := c.client.Do(req)
	if err != nil {
		return &integration.SyncResult{Success: false, Error: err.Error(), Timestamp: time.Now()}, err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &integration.SyncResult{Success: false, Error: string(respBody), Timestamp: time.Now()}, nil
	}

	var result map[string]string
	json.Unmarshal(respBody, &result)

	return &integration.SyncResult{
		Success:    true,
		ExternalID: result["key"],
		Timestamp:  time.Now(),
	}, nil
}

func (c *mockJiraClient) TestConnection(intg *integration.Integration) error {
	return nil
}

// --- mock store (workflow.Store interface) ---

type mockStore struct {
	executions map[int64]*mockExec
	nextID     int64
	runCounts  map[int64]int
}

type mockExec struct {
	status    string
	stepsJSON string
	errMsg    string
	completed *time.Time
}

func newMockStore() *mockStore {
	return &mockStore{
		executions: make(map[int64]*mockExec),
		runCounts:  make(map[int64]int),
	}
}

func (m *mockStore) InsertExecution(workflowID, tenantID int64, status, triggerEvent, stepsJSON string) (int64, error) {
	m.nextID++
	m.executions[m.nextID] = &mockExec{status: status, stepsJSON: stepsJSON}
	return m.nextID, nil
}

func (m *mockStore) UpdateExecution(id int64, status, stepsJSON, errMsg string, completedAt *time.Time) error {
	if e, ok := m.executions[id]; ok {
		e.status = status
		e.stepsJSON = stepsJSON
		e.errMsg = errMsg
		e.completed = completedAt
	}
	return nil
}

func (m *mockStore) IncrementWorkflowRunCount(id int64) error {
	m.runCounts[id]++
	return nil
}

// --- mock EDR provider ---

type mockEDRProvider struct {
	name string
}

func (p *mockEDRProvider) Name() string { return p.name }
func (p *mockEDRProvider) Authenticate() error {
	return nil
}
func (p *mockEDRProvider) ListEndpoints(limit, offset int) ([]edr.NormalizedEndpoint, int, error) {
	return nil, 0, nil
}
func (p *mockEDRProvider) ListAlerts(limit, offset int) ([]edr.NormalizedAlert, int, error) {
	return nil, 0, nil
}
func (p *mockEDRProvider) ListVulnerabilities(agentID string, limit, offset int) ([]edr.NormalizedVuln, int, error) {
	return nil, 0, nil
}

// --- mock PatchStore ---

type mockPatchStore struct {
	patches     map[string]*model.PatchEntry // keyed by kb article
	deployments []*model.PatchDeployment
	nextID      int64
	statusLog   map[int64]string
}

func newMockPatchStore() *mockPatchStore {
	return &mockPatchStore{
		patches:   make(map[string]*model.PatchEntry),
		statusLog: make(map[int64]string),
	}
}

func (s *mockPatchStore) GetPatchEntryByKB(tenantID int64, kb string) (*model.PatchEntry, error) {
	p, ok := s.patches[kb]
	if !ok {
		return nil, nil
	}
	if p.TenantID != tenantID {
		return nil, nil
	}
	return p, nil
}

func (s *mockPatchStore) InsertPatchDeployment(d *model.PatchDeployment) (int64, error) {
	s.nextID++
	d.ID = s.nextID
	s.deployments = append(s.deployments, d)
	return s.nextID, nil
}

func (s *mockPatchStore) UpdatePatchStatus(id int64, status string) error {
	s.statusLog[id] = status
	return nil
}

// --- helper to open temp store ---

func mustOpenStore(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open(:memory:) error = %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// --- tests ---

func TestSendSlackAction(t *testing.T) {
	var receivedBody map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &receivedBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	slack := &mockSlackClient{client: srv.Client(), webhookURL: srv.URL}
	action := &workflow.SendSlackAction{Client: slack}

	cfg := workflow.ActionConfig{
		Config:       map[string]string{"webhook_url": srv.URL, "channel": "soc", "severity": "high"},
		TriggerEvent: "finding_created",
		TenantID:     1,
		WorkflowName: "Test Workflow",
		StepName:     "Notify SOC",
	}

	result, err := action.Execute(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if !strings.Contains(result.Output, "slack alert sent") {
		t.Errorf("Output = %q, want it to contain 'slack alert sent'", result.Output)
	}
	if receivedBody == nil {
		t.Error("server received no body")
	}
}

func TestSendSlackActionNoClient(t *testing.T) {
	action := &workflow.SendSlackAction{}
	_, err := action.Execute(context.Background(), workflow.ActionConfig{
		Config: map[string]string{"webhook_url": "https://example.com"},
	})
	if err == nil {
		t.Error("Execute() error = nil, want error for nil client")
	}
}

func TestSendSlackActionNoWebhook(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	slack := &mockSlackClient{client: srv.Client()}
	action := &workflow.SendSlackAction{Client: slack}

	_, err := action.Execute(context.Background(), workflow.ActionConfig{
		Config: map[string]string{},
	})
	if err == nil {
		t.Error("Execute() error = nil, want error for missing webhook_url")
	}
}

func TestCreateJiraTicketAction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]string{"key": "ZDS-42"})
	}))
	defer srv.Close()

	jira := &mockJiraClient{client: srv.Client(), baseURL: srv.URL}
	action := &workflow.CreateJiraTicketAction{Client: jira}

	cfg := workflow.ActionConfig{
		Config: map[string]string{
			"jira_url": srv.URL,
			"project":  "ZDS",
			"token":    "test-token",
			"priority": "critical",
		},
		TriggerEvent: "severity_match",
		TenantID:     1,
		WorkflowName: "Critical Response",
		StepName:     "Create ticket",
	}

	result, err := action.Execute(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if result.ExternalID != "ZDS-42" {
		t.Errorf("ExternalID = %q, want %q", result.ExternalID, "ZDS-42")
	}
	if !strings.Contains(result.Output, "ZDS-42") {
		t.Errorf("Output = %q, want it to contain 'ZDS-42'", result.Output)
	}
}

func TestCreateJiraTicketActionNoClient(t *testing.T) {
	action := &workflow.CreateJiraTicketAction{}
	_, err := action.Execute(context.Background(), workflow.ActionConfig{
		Config: map[string]string{"jira_url": "https://x.atlassian.net", "project": "X", "token": "t"},
	})
	if err == nil {
		t.Error("Execute() error = nil, want error for nil client")
	}
}

func TestCreateJiraTicketActionMissingConfig(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	jira := &mockJiraClient{client: srv.Client(), baseURL: srv.URL}
	action := &workflow.CreateJiraTicketAction{Client: jira}

	_, err := action.Execute(context.Background(), workflow.ActionConfig{
		Config: map[string]string{"jira_url": srv.URL},
	})
	if err == nil {
		t.Error("Execute() error = nil, want error for incomplete config")
	}
}

func TestIsolateHostAction(t *testing.T) {
	tests := []struct {
		name    string
		config  map[string]string
		wantErr bool
		wantSub string
	}{
		{
			name:    "with host",
			config:  map[string]string{"host": "10.0.0.5"},
			wantSub: "10.0.0.5",
		},
		{
			name:    "with ip",
			config:  map[string]string{"ip": "192.168.1.1"},
			wantSub: "192.168.1.1",
		},
		{
			name:    "missing both",
			config:  map[string]string{},
			wantErr: true,
		},
	}

	action := &workflow.IsolateHostAction{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := action.Execute(context.Background(), workflow.ActionConfig{Config: tt.config})
			if tt.wantErr {
				if err == nil {
					t.Error("Execute() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("Execute() error = %v", err)
			}
			if !strings.Contains(result.Output, tt.wantSub) {
				t.Errorf("Output = %q, want it to contain %q", result.Output, tt.wantSub)
			}
		})
	}
}

func TestIsolateHostActionWithProvider(t *testing.T) {
	provider := &mockEDRProvider{name: "wazuh"}
	action := &workflow.IsolateHostAction{Provider: provider}

	result, err := action.Execute(context.Background(), workflow.ActionConfig{
		Config: map[string]string{"host": "10.0.0.5"},
	})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if !strings.Contains(result.Output, "wazuh") {
		t.Errorf("Output = %q, want it to contain provider name 'wazuh'", result.Output)
	}
	if !strings.Contains(result.Output, "10.0.0.5") {
		t.Errorf("Output = %q, want it to contain host '10.0.0.5'", result.Output)
	}
	if !strings.Contains(result.Output, "lacks isolate capability") {
		t.Errorf("Output = %q, want it to note missing isolate capability", result.Output)
	}
}

func TestIsolateHostActionNoProvider(t *testing.T) {
	action := &workflow.IsolateHostAction{}

	result, err := action.Execute(context.Background(), workflow.ActionConfig{
		Config: map[string]string{"host": "10.0.0.5"},
	})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if !strings.Contains(result.Output, "no edr provider configured") {
		t.Errorf("Output = %q, want it to note no provider configured", result.Output)
	}
}

// mockIsolatingProvider implements both EDRProvider and EndpointIsolator so the
// resolve-host-then-isolate path can be exercised end to end.
type mockIsolatingProvider struct {
	mockEDRProvider
	endpoints  []edr.NormalizedEndpoint
	isolated   []string // external IDs passed to IsolateEndpoint
	isolateErr error
}

func (p *mockIsolatingProvider) ListEndpoints(limit, offset int) ([]edr.NormalizedEndpoint, int, error) {
	return p.endpoints, len(p.endpoints), nil
}

func (p *mockIsolatingProvider) IsolateEndpoint(externalID string) error {
	if p.isolateErr != nil {
		return p.isolateErr
	}
	p.isolated = append(p.isolated, externalID)
	return nil
}

func TestIsolateHostActionIsolatesResolvedEndpoint(t *testing.T) {
	provider := &mockIsolatingProvider{
		mockEDRProvider: mockEDRProvider{name: "crowdstrike"},
		endpoints: []edr.NormalizedEndpoint{
			{ExternalID: "dev-1", Hostname: "ws01", IP: "10.0.0.5"},
			{ExternalID: "dev-2", Hostname: "ws02", IP: "10.0.0.6"},
		},
	}
	action := &workflow.IsolateHostAction{Provider: provider}

	// Match by IP.
	result, err := action.Execute(context.Background(), workflow.ActionConfig{
		Config: map[string]string{"host": "10.0.0.6"},
	})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if len(provider.isolated) != 1 || provider.isolated[0] != "dev-2" {
		t.Errorf("isolated = %v, want [dev-2]", provider.isolated)
	}
	if result.ExternalID != "dev-2" || !strings.Contains(result.Output, "isolated") {
		t.Errorf("result = %+v, want isolated dev-2", result)
	}
}

func TestIsolateHostActionHostNotFound(t *testing.T) {
	provider := &mockIsolatingProvider{
		mockEDRProvider: mockEDRProvider{name: "wazuh"},
		endpoints:       []edr.NormalizedEndpoint{{ExternalID: "a", Hostname: "other", IP: "1.2.3.4"}},
	}
	action := &workflow.IsolateHostAction{Provider: provider}

	result, err := action.Execute(context.Background(), workflow.ActionConfig{
		Config: map[string]string{"host": "10.0.0.5"},
	})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if len(provider.isolated) != 0 {
		t.Errorf("isolated = %v, want none (host not in inventory)", provider.isolated)
	}
	if !strings.Contains(result.Output, "not found") {
		t.Errorf("Output = %q, want 'not found'", result.Output)
	}
}

func TestIsolateHostActionIsolateError(t *testing.T) {
	provider := &mockIsolatingProvider{
		mockEDRProvider: mockEDRProvider{name: "sentinelone"},
		endpoints:       []edr.NormalizedEndpoint{{ExternalID: "s1", Hostname: "ws01", IP: "10.0.0.5"}},
		isolateErr:      errIsolateFailed,
	}
	action := &workflow.IsolateHostAction{Provider: provider}

	if _, err := action.Execute(context.Background(), workflow.ActionConfig{
		Config: map[string]string{"host": "ws01"},
	}); err == nil {
		t.Error("Execute() error = nil, want an error when isolation fails")
	}
}

var errIsolateFailed = fmt.Errorf("isolation API returned 500")

func TestDeployPatchAction(t *testing.T) {
	tests := []struct {
		name    string
		config  map[string]string
		wantSub string
	}{
		{
			name:    "with patch and target",
			config:  map[string]string{"patch_id": "KB123", "target": "10.0.0.5"},
			wantSub: "patch=KB123",
		},
		{
			name:    "no specific patch",
			config:  map[string]string{},
			wantSub: "patch deployment requested",
		},
	}

	action := &workflow.DeployPatchAction{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := action.Execute(context.Background(), workflow.ActionConfig{Config: tt.config})
			if err != nil {
				t.Fatalf("Execute() error = %v", err)
			}
			if !strings.Contains(result.Output, tt.wantSub) {
				t.Errorf("Output = %q, want it to contain %q", result.Output, tt.wantSub)
			}
		})
	}
}

func TestDeployPatchActionWithMockStore(t *testing.T) {
	ps := newMockPatchStore()
	ps.patches["KB5001"] = &model.PatchEntry{
		ID:          1,
		TenantID:    1,
		PackageName: "Windows Security Update",
		KBArticle:   "KB5001",
		Severity:    "critical",
		Status:      "approved",
	}

	action := &workflow.DeployPatchAction{Store: ps}

	cfg := workflow.ActionConfig{
		Config:   map[string]string{"patch_id": "KB5001", "target": "agent-001"},
		TenantID: 1,
	}

	result, err := action.Execute(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if !strings.Contains(result.Output, "patch deployment created") {
		t.Errorf("Output = %q, want it to contain 'patch deployment created'", result.Output)
	}
	if result.ExternalID == "" {
		t.Error("ExternalID is empty, want deployment ID")
	}
	if len(ps.deployments) != 1 {
		t.Fatalf("deployments count = %d, want 1", len(ps.deployments))
	}
	d := ps.deployments[0]
	if d.PatchID != 1 {
		t.Errorf("deployment PatchID = %d, want 1", d.PatchID)
	}
	if d.AgentID != "agent-001" {
		t.Errorf("deployment AgentID = %q, want %q", d.AgentID, "agent-001")
	}
	if d.Status != "pending" {
		t.Errorf("deployment Status = %q, want %q", d.Status, "pending")
	}
	if ps.statusLog[1] != "deployed" {
		t.Errorf("patch status = %q, want %q", ps.statusLog[1], "deployed")
	}
}

func TestDeployPatchActionPatchNotFound(t *testing.T) {
	ps := newMockPatchStore()
	action := &workflow.DeployPatchAction{Store: ps}

	cfg := workflow.ActionConfig{
		Config:   map[string]string{"patch_id": "KB9999"},
		TenantID: 1,
	}

	result, err := action.Execute(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if !strings.Contains(result.Output, "not found") {
		t.Errorf("Output = %q, want it to contain 'not found'", result.Output)
	}
}

func TestDeployPatchActionWithRealStore(t *testing.T) {
	db := mustOpenStore(t)

	// Create an asset so FK constraints are satisfied.
	now := time.Now()
	asset := &model.Asset{
		TenantID:  1,
		Context:   "internal",
		IPAddress: "10.0.0.50",
		Hostname:  "test-host",
		FirstSeen: now,
		LastSeen:  now,
	}
	assetID, err := db.InsertAsset(asset)
	if err != nil {
		t.Fatalf("InsertAsset() error = %v", err)
	}

	// Insert a patch entry to look up.
	entry := &model.PatchEntry{
		TenantID:         1,
		PackageName:      "openssl",
		Vendor:           "OpenSSL",
		CurrentVersion:   "3.0.0",
		AvailableVersion: "3.0.13",
		OS:               "linux",
		Category:         "os",
		Severity:         "critical",
		KBArticle:        "KB-SSL-001",
		Status:           "approved",
	}
	patchID, err := db.InsertPatchEntry(entry)
	if err != nil {
		t.Fatalf("InsertPatchEntry() error = %v", err)
	}

	action := &workflow.DeployPatchAction{Store: db}
	cfg := workflow.ActionConfig{
		Config:   map[string]string{"patch_id": "KB-SSL-001", "target": "agent-abc", "asset_id": fmt.Sprintf("%d", assetID)},
		TenantID: 1,
	}

	result, err := action.Execute(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if !strings.Contains(result.Output, "patch deployment created") {
		t.Errorf("Output = %q, want it to contain 'patch deployment created'", result.Output)
	}
	if result.ExternalID == "" {
		t.Error("ExternalID is empty, want deployment ID")
	}

	// Verify deployment was persisted.
	deployID := result.ExternalID
	var gotID int64
	fmt.Sscanf(deployID, "%d", &gotID)
	dep, err := db.GetPatchDeployment(gotID)
	if err != nil {
		t.Fatalf("GetPatchDeployment(%d) error = %v", gotID, err)
	}
	if dep == nil {
		t.Fatalf("GetPatchDeployment(%d) = nil, want deployment", gotID)
	}
	if dep.PatchID != patchID {
		t.Errorf("deployment PatchID = %d, want %d", dep.PatchID, patchID)
	}
	if dep.Status != "pending" {
		t.Errorf("deployment Status = %q, want %q", dep.Status, "pending")
	}
	if dep.AgentID != "agent-abc" {
		t.Errorf("deployment AgentID = %q, want %q", dep.AgentID, "agent-abc")
	}

	// Verify patch status was updated to deployed.
	updated, err := db.GetPatchEntry(patchID)
	if err != nil {
		t.Fatalf("GetPatchEntry(%d) error = %v", patchID, err)
	}
	if updated.Status != "deployed" {
		t.Errorf("patch Status = %q, want %q", updated.Status, "deployed")
	}
}

func TestRunScanAction(t *testing.T) {
	tests := []struct {
		name    string
		config  map[string]string
		wantSub string
	}{
		{
			name:    "vuln scan",
			config:  map[string]string{"type": "vuln", "target": "10.0.0.0/24"},
			wantSub: "type=vuln",
		},
		{
			name:    "default type",
			config:  map[string]string{},
			wantSub: "type=vulnerability",
		},
	}

	action := &workflow.RunScanAction{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := action.Execute(context.Background(), workflow.ActionConfig{Config: tt.config})
			if err != nil {
				t.Fatalf("Execute() error = %v", err)
			}
			if !strings.Contains(result.Output, tt.wantSub) {
				t.Errorf("Output = %q, want it to contain %q", result.Output, tt.wantSub)
			}
		})
	}
}

func TestWebhookAction(t *testing.T) {
	var receivedPayload map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q, want %q", ct, "application/json")
		}
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &receivedPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	action := &workflow.WebhookAction{HTTPClient: srv.Client(), AllowPrivateNetworks: true}
	cfg := workflow.ActionConfig{
		Config: map[string]string{
			"url":    srv.URL,
			"custom": "data",
		},
		TriggerEvent: "cve_match",
		TenantID:     5,
		WorkflowName: "CVE Response",
		StepName:     "Fire webhook",
	}

	result, err := action.Execute(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if !strings.Contains(result.Output, "webhook delivered") {
		t.Errorf("Output = %q, want it to contain 'webhook delivered'", result.Output)
	}
	if receivedPayload["workflow"] != "CVE Response" {
		t.Errorf("payload workflow = %q, want %q", receivedPayload["workflow"], "CVE Response")
	}
	if receivedPayload["custom"] != "data" {
		t.Errorf("payload custom = %q, want %q", receivedPayload["custom"], "data")
	}
}

func TestWebhookActionNoURL(t *testing.T) {
	action := &workflow.WebhookAction{}
	_, err := action.Execute(context.Background(), workflow.ActionConfig{Config: map[string]string{}})
	if err == nil {
		t.Error("Execute() error = nil, want error for missing url")
	}
}

func TestWebhookActionBadScheme(t *testing.T) {
	action := &workflow.WebhookAction{}
	_, err := action.Execute(context.Background(), workflow.ActionConfig{
		Config: map[string]string{"url": "ftp://example.com/hook"},
	})
	if err == nil {
		t.Error("Execute() error = nil, want error for ftp scheme")
	}
}

func TestWebhookActionServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	action := &workflow.WebhookAction{HTTPClient: srv.Client(), AllowPrivateNetworks: true}
	_, err := action.Execute(context.Background(), workflow.ActionConfig{
		Config: map[string]string{"url": srv.URL},
	})
	if err == nil {
		t.Error("Execute() error = nil, want error for 500 response")
	}
}

func TestWebhookActionAuthHeader(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	action := &workflow.WebhookAction{HTTPClient: srv.Client(), AllowPrivateNetworks: true}
	_, err := action.Execute(context.Background(), workflow.ActionConfig{
		Config: map[string]string{
			"url":         srv.URL,
			"auth_header": "Bearer secret-token",
		},
	})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if gotAuth != "Bearer secret-token" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer secret-token")
	}
}

func TestActionRegistryLookup(t *testing.T) {
	reg := workflow.NewActionRegistry()
	reg.Register("test_action", &workflow.RunScanAction{})

	if got := reg.Get("test_action"); got == nil {
		t.Error("Get(test_action) = nil, want executor")
	}
	if got := reg.Get("nonexistent"); got != nil {
		t.Errorf("Get(nonexistent) = %v, want nil", got)
	}
}

func TestDefaultRegistryHasAllActions(t *testing.T) {
	reg := workflow.DefaultRegistry(nil, nil, nil, nil, nil)

	actions := []string{"notify", "create_ticket", "isolate_host", "deploy_patch", "run_scan", "webhook"}
	for _, a := range actions {
		t.Run(a, func(t *testing.T) {
			if reg.Get(a) == nil {
				t.Errorf("DefaultRegistry missing executor for %q", a)
			}
		})
	}
}

func TestEngineWithRegistry(t *testing.T) {
	var webhookCalled bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ms := newMockStore()
	eng := workflow.NewEngine(ms)

	reg := workflow.NewActionRegistry()
	reg.Register("webhook", &workflow.WebhookAction{HTTPClient: srv.Client(), AllowPrivateNetworks: true})
	eng.SetRegistry(reg)

	wf := &workflow.Workflow{
		ID:       10,
		TenantID: 1,
		Name:     "Webhook Test",
		Trigger:  "manual",
		Steps: []workflow.WorkflowStep{
			{StepNumber: 1, Name: "Fire hook", Action: "webhook", Config: map[string]string{"url": srv.URL}, OnFailure: "stop", TimeoutSecs: 30},
		},
	}

	exec, err := eng.Execute(wf, "manual")
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if !webhookCalled {
		t.Error("webhook was not called")
	}
	if exec.Status != "completed" {
		t.Errorf("Status = %q, want %q", exec.Status, "completed")
	}
	if exec.Steps[0].Status != "completed" {
		t.Errorf("step 0 Status = %q, want %q", exec.Steps[0].Status, "completed")
	}
}

func TestEngineRegistryMissingExecutorFailsClosed(t *testing.T) {
	ms := newMockStore()
	eng := workflow.NewEngine(ms)

	// A configured registry must fail closed when an executor is missing.
	reg := workflow.NewActionRegistry()
	eng.SetRegistry(reg)

	wf := &workflow.Workflow{
		ID:       11,
		TenantID: 1,
		Name:     "Missing Executor Test",
		Trigger:  "manual",
		Steps: []workflow.WorkflowStep{
			{StepNumber: 1, Name: "Notify", Action: "notify", Config: map[string]string{}, OnFailure: "stop", TimeoutSecs: 30},
			{StepNumber: 2, Name: "Must remain pending", Action: "notify", Config: map[string]string{}, OnFailure: "stop", TimeoutSecs: 30},
		},
	}

	exec, err := eng.Execute(wf, "manual")
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if exec.Status != "failed" {
		t.Errorf("Status = %q, want %q", exec.Status, "failed")
	}
	if len(exec.Steps) != 2 {
		t.Fatalf("Steps length = %d, want 2", len(exec.Steps))
	}
	if exec.Steps[0].Status != "failed" || exec.Steps[0].Output != "" {
		t.Errorf("missing executor must fail without simulated output: %+v", exec.Steps[0])
	}
	if !strings.Contains(exec.Error, "executor missing for notify") || exec.Steps[0].Error != exec.Error {
		t.Errorf("missing-executor error not recorded: execution=%q, step=%q", exec.Error, exec.Steps[0].Error)
	}
	if next := exec.Steps[1]; next.Status != "pending" || next.StartedAt != nil || next.CompletedAt != nil || next.Output != "" || next.Error != "" {
		t.Errorf("next step must remain undispatched: %+v", next)
	}
	stored := ms.executions[exec.ID]
	if stored == nil {
		t.Fatal("execution was not persisted")
	}
	if stored.status != "failed" || stored.errMsg != exec.Error || stored.completed == nil {
		t.Errorf("failed execution and error not persisted: %+v", stored)
	}
	wantSteps, err := json.Marshal(exec.Steps)
	if err != nil {
		t.Fatal(err)
	}
	if stored.stepsJSON != string(wantSteps) {
		t.Errorf("persisted steps = %s, want %s", stored.stepsJSON, wantSteps)
	}
}

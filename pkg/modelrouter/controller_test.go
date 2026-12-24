package modelrouter

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"
)

// intentMock returns structured JSON matching the controller's schema.
type intentMock struct {
	name   string
	models []string
	action Action
	calls  int
}

func (m *intentMock) Name() string     { return m.name }
func (m *intentMock) Models() []string { return m.models }
func (m *intentMock) Complete(_ context.Context, _ []Message, _ CompletionOptions) (*CompletionResponse, error) {
	m.calls++
	data, _ := json.Marshal(m.action)
	return &CompletionResponse{
		Content:  string(data),
		Provider: m.name,
		Model:    m.models[0],
	}, nil
}

func setupController(action Action) *Controller {
	router := NewRouter(slog.Default())
	mock := &intentMock{
		name:   "test",
		models: []string{"test-model"},
		action: action,
	}
	router.RegisterProvider(mock)
	cfg := DefaultConfig()
	return NewController(router, cfg, "test-model")
}

func TestControllerListProviders(t *testing.T) {
	ctrl := setupController(Action{
		Intent:     IntentListProviders,
		Parameters: map[string]string{},
		Response:   "listing providers",
	})

	resp, err := ctrl.Handle(context.Background(), "what providers do you have")
	if err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	if resp == "" {
		t.Error("Handle() returned empty response")
	}
	if !contains(resp, "test") {
		t.Errorf("Handle() = %q, want to contain provider name", resp)
	}
}

func TestControllerStatus(t *testing.T) {
	ctrl := setupController(Action{
		Intent:     IntentStatus,
		Parameters: map[string]string{},
		Response:   "showing status",
	})

	resp, err := ctrl.Handle(context.Background(), "show me the config")
	if err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	if !contains(resp, "Providers") {
		t.Errorf("Handle() = %q, want to contain 'Providers'", resp)
	}
}

func TestControllerHelp(t *testing.T) {
	ctrl := setupController(Action{
		Intent:     IntentHelp,
		Parameters: map[string]string{},
		Response:   "here's what I can do",
	})

	resp, err := ctrl.Handle(context.Background(), "help")
	if err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	if !contains(resp, "talk to me naturally") {
		t.Errorf("Handle() = %q, want help text", resp)
	}
}

func TestExactReadOnlyCommandsSkipIntentInference(t *testing.T) {
	for _, command := range []string{"help", "/status", "list providers", "/models"} {
		t.Run(command, func(t *testing.T) {
			router := NewRouter(slog.Default())
			provider := &intentMock{name: "test", models: []string{"test-model"}, action: Action{Intent: IntentChat, Response: "inference should not run"}}
			router.RegisterProvider(provider)
			controller := NewController(router, DefaultConfig(), "test-model")
			response, err := controller.Handle(context.Background(), command)
			if err != nil {
				t.Fatal(err)
			}
			if response == "" || provider.calls != 0 {
				t.Fatalf("response=%q provider calls=%d, want response and no inference", response, provider.calls)
			}
		})
	}
}

func TestControllerSwitchModel(t *testing.T) {
	ctrl := setupController(Action{
		Intent:     IntentSwitchModel,
		Parameters: map[string]string{"agent": "threat-classifier", "model": "gpt-4o"},
		Response:   "switching",
	})

	resp, err := ctrl.Handle(context.Background(), "switch threat-classifier to gpt-4o")
	if err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	if !contains(resp, "Switched") {
		t.Errorf("Handle() = %q, want confirmation", resp)
	}
	// Verify config was updated.
	ac := ctrl.config.Agents["threat-classifier"]
	if ac.Model != "gpt-4o" {
		t.Errorf("agent model = %q, want %q", ac.Model, "gpt-4o")
	}
}

func TestControllerAddFallback(t *testing.T) {
	ctrl := setupController(Action{
		Intent:     IntentAddFallback,
		Parameters: map[string]string{"chain": "default", "provider": "gemini"},
		Response:   "adding",
	})

	resp, err := ctrl.Handle(context.Background(), "add gemini to the default fallback")
	if err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	if !contains(resp, "Added") || !contains(resp, "gemini") {
		t.Errorf("Handle() = %q, want confirmation with 'gemini'", resp)
	}
}

func TestControllerSetTemperature(t *testing.T) {
	ctrl := setupController(Action{
		Intent:     IntentSetTemperature,
		Parameters: map[string]string{"agent": "general", "temperature": "0.3"},
		Response:   "setting temp",
	})

	resp, err := ctrl.Handle(context.Background(), "set general temperature to 0.3")
	if err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	if !contains(resp, "0.3") {
		t.Errorf("Handle() = %q, want temperature in response", resp)
	}
	ac := ctrl.config.Agents["general"]
	if ac.Temperature != 0.3 {
		t.Errorf("agent temperature = %f, want %f", ac.Temperature, 0.3)
	}
}

func TestControllerChat(t *testing.T) {
	ctrl := setupController(Action{
		Intent:     IntentChat,
		Parameters: map[string]string{},
		Response:   "Hey, what's up?",
	})

	resp, err := ctrl.Handle(context.Background(), "hello there")
	if err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	if resp != "Hey, what's up?" {
		t.Errorf("Handle() = %q, want chat response", resp)
	}
}

func TestControllerClearHistory(t *testing.T) {
	ctrl := setupController(Action{
		Intent:     IntentChat,
		Parameters: map[string]string{},
		Response:   "hi",
	})

	// Build up some history.
	ctrl.Handle(context.Background(), "hello")
	ctrl.Handle(context.Background(), "how are you")

	if len(ctrl.history) <= 1 {
		t.Fatal("history should have grown")
	}

	ctrl.ClearHistory()
	if len(ctrl.history) != 1 {
		t.Errorf("ClearHistory() left %d messages, want 1 (system only)", len(ctrl.history))
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsLower(s, substr))
}

func containsLower(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

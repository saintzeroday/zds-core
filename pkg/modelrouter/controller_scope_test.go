package modelrouter

import (
	"context"
	"strings"
	"testing"
)

func TestControllerHistoryCannotCrossPolicyScopes(t *testing.T) {
	customerPolicy := ClassificationPolicy{ClassificationCustomer: {"test"}, ClassificationPublic: {"test"}}
	customer, err := WithClassification(context.Background(), ClassificationCustomer, customerPolicy)
	if err != nil {
		t.Fatal(err)
	}
	public, err := WithClassification(context.Background(), ClassificationPublic, customerPolicy)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name        string
		first, next context.Context
	}{
		{"declassification", customer, public},
		{"remove classification", customer, context.Background()},
		{"switch tenant", WithInferenceMetadata(customer, InferenceMetadata{TenantID: "tenant-a"}), WithInferenceMetadata(customer, InferenceMetadata{TenantID: "tenant-b"})},
		{"remove tenant", WithInferenceMetadata(customer, InferenceMetadata{TenantID: "tenant-a"}), customer},
		{"widen provider eligibility", WithProviderAllowlist(context.Background(), []string{"test"}), context.Background()},
		{"change approved providers", WithProviderAllowlist(context.Background(), []string{"test"}), WithProviderAllowlist(context.Background(), []string{"test", "other"})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			router := NewRouter(nil)
			router.RegisterProvider(&functionProvider{name: "test", complete: func(_ context.Context, messages []Message, _ CompletionOptions) (*CompletionResponse, error) {
				calls++
				if calls > 1 {
					for _, m := range messages {
						if strings.Contains(m.Content, "synthetic prior tenant detail") {
							t.Error("prior conversation crossed scope")
						}
					}
				}
				return &CompletionResponse{Content: `{"intent":"chat","parameters":{},"response":"ok"}`}, nil
			}})
			controller := NewController(router, DefaultConfig(), "test-model")
			if _, err := controller.Handle(tt.first, "synthetic prior tenant detail"); err != nil {
				t.Fatal(err)
			}
			if _, err := controller.Handle(tt.next, "next request"); err == nil {
				t.Fatal("scope change was accepted")
			}
			if calls != 1 {
				t.Fatalf("scope change dispatched %d calls", calls)
			}
			controller.ClearHistory()
			if _, err := controller.Handle(tt.next, "fresh request"); err != nil {
				t.Fatalf("fresh conversation rejected: %v", err)
			}
			if calls != 2 {
				t.Fatalf("fresh conversation calls=%d", calls)
			}
		})
	}
}

func TestControllerHistoryAllowsNewTaskWithSamePolicy(t *testing.T) {
	calls := 0
	router := NewRouter(nil)
	router.RegisterProvider(&functionProvider{name: "test", complete: func(_ context.Context, messages []Message, _ CompletionOptions) (*CompletionResponse, error) {
		calls++
		if calls == 2 && len(messages) != 4 {
			t.Errorf("history lost between tasks: %d messages", len(messages))
		}
		return &CompletionResponse{Content: `{"intent":"chat","parameters":{},"response":"ok"}`}, nil
	}})
	controller := NewController(router, DefaultConfig(), "test-model")
	for _, task := range []string{"one", "two"} {
		ctx, err := WithClassification(context.Background(), ClassificationCustomer, ClassificationPolicy{ClassificationCustomer: {"test"}})
		if err != nil {
			t.Fatal(err)
		}
		ctx = WithInferenceMetadata(ctx, InferenceMetadata{TaskID: task, TenantID: "tenant-a"})
		if _, err := controller.Handle(ctx, "synthetic message"); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatalf("calls=%d", calls)
	}
}

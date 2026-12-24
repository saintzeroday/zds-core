//go:build linux

package repair_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
	"github.com/saintzeroday/zds-core/pkg/repair"
)

type provider struct {
	calls int
	mode  string
	seen  model.RepairRequest
}

func (p *provider) Name() string     { return "repair-fixture" }
func (p *provider) Models() []string { return []string{"repair-fixture-v1"} }
func (p *provider) Complete(_ context.Context, messages []modelrouter.Message, opts modelrouter.CompletionOptions) (*modelrouter.CompletionResponse, error) {
	p.calls++
	_ = json.Unmarshal([]byte(messages[1].Content), &p.seen)
	proposal := model.RepairProposal{BaseSHA256: p.seen.BaseSHA256, Hypothesis: "fix observed output", Changes: []model.RepairChange{{Path: "main.py", Content: "fixed"}}}
	raw, _ := json.Marshal(proposal)
	if p.mode == "forged" {
		raw = []byte(strings.TrimSuffix(string(raw), "}") + `,"passed":true}`)
	}
	r := &modelrouter.CompletionResponse{Content: string(raw), StopReason: "stop", Usage: modelrouter.Usage{Reported: true, PromptTokens: 12, CompletionTokens: 8, TotalTokens: 20}}
	if p.mode == "tool" {
		r.ToolCalls = []modelrouter.ToolCall{{Name: "run_shell"}}
	}
	return r, nil
}
func TestRepairRouterUsesCorePolicyContextAndAudit(t *testing.T) {
	e, db, _ := fixture(t)
	p := &provider{}
	router := modelrouter.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
	router.RegisterProvider(p)
	recorder, err := db.NewInferenceRecorder(1)
	if err != nil {
		t.Fatal(err)
	}
	router.SetInferenceRecorder(recorder)
	ctx, err := modelrouter.WithClassification(context.Background(), modelrouter.ClassificationPublic, modelrouter.ClassificationPolicy{modelrouter.ClassificationPublic: {p.Name()}})
	if err != nil {
		t.Fatal(err)
	}
	ctx = modelrouter.WithInferenceMetadata(ctx, modelrouter.InferenceMetadata{TenantID: "1"})
	result, err := e.Run(ctx, 1, "repair-test", &repair.RouterProposer{Router: router, Model: "repair-fixture-v1"})
	if err != nil || result.Status != "awaiting_review" || p.calls != 1 {
		t.Fatal(result, err, p.calls)
	}
	if len(p.seen.Feedback) != 1 || p.seen.Feedback[0].Passed || p.seen.BaseSHA256 != repair.Hash(contract().BaseFiles) {
		t.Fatal("missing failure context")
	}
	// Scope is checked before dispatch even when a model is already registered.
	bad := modelrouter.WithInferenceMetadata(ctx, modelrouter.InferenceMetadata{TenantID: "2"})
	if _, err = (&repair.RouterProposer{Router: router, Model: "repair-fixture-v1"}).Propose(bad, contract(), p.seen); err == nil || p.calls != 1 {
		t.Fatal("tenant mismatch dispatched")
	}
	denied, _ := modelrouter.WithClassification(context.Background(), modelrouter.ClassificationPublic, modelrouter.ClassificationPolicy{modelrouter.ClassificationPublic: {}})
	denied = modelrouter.WithInferenceMetadata(denied, modelrouter.InferenceMetadata{TenantID: "1"})
	if _, err = (&repair.RouterProposer{Router: router, Model: "repair-fixture-v1"}).Propose(denied, contract(), p.seen); err == nil || p.calls != 1 {
		t.Fatal("denied provider dispatched")
	}
}
func TestRepairRouterRejectsModelSuccessClaimsAndTools(t *testing.T) {
	for _, mode := range []string{"forged", "tool"} {
		t.Run(mode, func(t *testing.T) {
			e, _, _ := fixture(t)
			r := pending(t, e)
			p := &provider{mode: mode}
			router := modelrouter.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
			router.RegisterProvider(p)
			ctx, _ := modelrouter.WithClassification(context.Background(), modelrouter.ClassificationPublic, modelrouter.ClassificationPolicy{modelrouter.ClassificationPublic: {p.Name()}})
			ctx = modelrouter.WithInferenceMetadata(ctx, modelrouter.InferenceMetadata{TenantID: "1"})
			_, err := (&repair.RouterProposer{Router: router, Model: "repair-fixture-v1"}).Propose(ctx, r.Contract, r.Attempts[0].Request)
			if err == nil {
				t.Fatal("untrusted completion accepted")
			}
		})
	}
}

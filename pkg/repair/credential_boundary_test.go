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

// Deliberately synthetic pattern; no real credential is loaded by these tests.
func syntheticCredential() string { return "ghp_" + strings.Repeat("a", 36) }

func TestRepairRejectsCredentialContractBeforePersistence(t *testing.T) {
	for _, name := range []string{".env", "config/.env.local", "auth.json", ".aws/credentials", ".codex/config.toml", "private.key", "source.py"} {
		t.Run(name, func(t *testing.T) {
			c := contract()
			c.BaseFiles[name] = "fixture"
			if name == "source.py" {
				c.BaseFiles[name] = syntheticCredential()
			}
			if err := repair.ValidateContract(c); err == nil {
				t.Fatal("credential-bearing contract accepted")
			}
			// Nil dependencies prove refusal precedes storage and execution.
			if _, err := (&repair.Engine{}).Create(context.Background(), c); err == nil {
				t.Fatal("credential-bearing contract accepted")
			}
		})
	}
	c := contract()
	c.AllowedPaths = append(c.AllowedPaths, ".env")
	if err := repair.ValidateContract(c); err == nil {
		t.Fatal("credential destination allowed")
	}
	c = contract()
	c.Cases[0].Input = json.RawMessage(`{"value":"\u0067hp_` + strings.Repeat("a", 36) + `"}`)
	if err := repair.ValidateContract(c); err == nil {
		t.Fatal("JSON-escaped credential accepted")
	}
}

func TestRepairRejectsCredentialProposal(t *testing.T) {
	c := contract()
	for _, field := range []string{"content", "hypothesis", "lesson", "path"} {
		t.Run(field, func(t *testing.T) {
			p := model.RepairProposal{BaseSHA256: repair.Hash(c.BaseFiles), Hypothesis: "fix", Changes: []model.RepairChange{{Path: "main.py", Content: "fixed"}}}
			switch field {
			case "content":
				p.Changes[0].Content = syntheticCredential()
			case "hypothesis":
				p.Hypothesis = syntheticCredential()
			case "lesson":
				p.Lesson = syntheticCredential()
			case "path":
				p.Changes[0].Path = ".env"
			}
			if _, err := repair.Apply(c.BaseFiles, append(c.AllowedPaths, ".env"), p); err == nil {
				t.Fatal("credential proposal accepted")
			}
		})
	}
}

func TestRepairCredentialRequestNeverReachesProvider(t *testing.T) {
	for _, field := range []string{"source", "path", "objective", "feedback", "duplicate-feedback"} {
		t.Run(field, func(t *testing.T) {
			p := &provider{}
			router := modelrouter.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
			router.RegisterProvider(p)
			ctx, _ := modelrouter.WithClassification(context.Background(), modelrouter.ClassificationPublic, modelrouter.ClassificationPolicy{modelrouter.ClassificationPublic: {p.Name()}})
			ctx = modelrouter.WithInferenceMetadata(ctx, modelrouter.InferenceMetadata{TenantID: "1"})
			c := contract()
			r := model.RepairRequest{RunID: c.ID, Attempt: 1, Objective: c.Objective, Files: c.BaseFiles, AllowedPaths: c.AllowedPaths}
			switch field {
			case "source":
				r.Files["main.py"] = syntheticCredential()
			case "path":
				r.Files[".env"] = "fixture"
			case "objective":
				r.Objective = syntheticCredential()
			case "feedback":
				r.Feedback = []model.RepairCheck{{Actual: json.RawMessage(`{"value":"\u0067hp_` + strings.Repeat("a", 36) + `"}`)}}
			}
			if field == "duplicate-feedback" {
				r.Feedback = []model.RepairCheck{{Actual: json.RawMessage(`{"value":"\u0067hp_` + strings.Repeat("a", 36) + `","value":"clean"}`)}}
			}
			r.BaseSHA256 = repair.Hash(r.Files)
			_, err := (&repair.RouterProposer{Router: router, Model: "repair-fixture-v1"}).Propose(ctx, c, r)
			if err == nil || p.calls != 0 {
				t.Fatalf("credential request dispatched: calls=%d err=%v", p.calls, err)
			}
			if strings.Contains(err.Error(), syntheticCredential()) {
				t.Fatal("credential leaked in error")
			}
		})
	}
}

func TestRepairRejectsCredentialFeedbackBeforePersistence(t *testing.T) {
	e, db, _ := fixture(t)
	e.Evaluator = evaluateFunc(func(_ context.Context, c model.RepairContract, _ map[string]string) ([]model.RepairCheck, error) {
		return []model.RepairCheck{{Name: c.Cases[0].Name, Expected: c.Cases[0].Expected, Actual: json.RawMessage(`{"value":"` + syntheticCredential() + `"}`), Reason: "output_mismatch"}}, nil
	})
	if _, err := e.Verify(context.Background(), 1, "repair-test"); err == nil {
		t.Fatal("credential feedback accepted")
	}
	r, err := db.LoadRepairRun(context.Background(), 1, "repair-test")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), syntheticCredential()) || len(r.Baseline) > 0 || r.Status != "blocked" {
		t.Fatal("credential feedback persisted or run not blocked")
	}
}

func TestRepairRejectsRestoredCredentialData(t *testing.T) {
	for _, field := range []string{"candidate", "request", "feedback"} {
		t.Run(field, func(t *testing.T) {
			e, db, _ := fixture(t)
			r := pending(t, e)
			switch field {
			case "candidate":
				r.Candidate[".env"] = "fixture"
			case "request":
				r.Attempts[0].Request.Files[".env"] = "fixture"
			case "feedback":
				r.Attempts[0].Request.Feedback[0].Actual = json.RawMessage(`{"value":"` + syntheticCredential() + `"}`)
			}
			old := r.Revision
			r.Revision++
			// Bypass Engine to simulate state written by a previous version.
			if err := db.SaveRepairRun(context.Background(), r, old); err != nil {
				t.Fatal(err)
			}
			calls := 0
			p := proposeFunc(func(context.Context, model.RepairContract, model.RepairRequest) (model.RepairProposal, error) {
				calls++
				return model.RepairProposal{}, nil
			})
			if _, err := e.Propose(context.Background(), 1, "repair-test", p); err == nil || calls != 0 {
				t.Fatal("restored credential data reached proposer")
			}
			if _, err := e.Next(context.Background(), 1, "repair-test"); err == nil {
				t.Fatal("restored credential data returned")
			}
		})
	}
}

func TestRepairRejectsDuplicateCredentialJSON(t *testing.T) {
	for _, payload := range []string{
		`{"value":"\u0067hp_` + strings.Repeat("a", 36) + `","value":"clean"}`,
		`{"password":"syntheticCredentialValue","password":"clean"}`,
	} {
		c := contract()
		c.Cases[0].Input = json.RawMessage(payload)
		if err := repair.ValidateContract(c); err == nil {
			t.Fatal("duplicate key concealed credential")
		}
	}
}

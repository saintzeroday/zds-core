package repair

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/google/uuid"
)

// JSONEvaluator runs each input in a fresh offline environment. Expected
// answers, sibling cases, scoring code, database and canonical repository are
// never uploaded. It compares stdout outside the candidate environment.
// This adapter supports bounded text source trees with a JSON stdin/stdout entry
// point; it does not claim independent verification of arbitrary repository tests.
type JSONEvaluator struct {
	Backend  execution.Backend
	Recorder execution.Recorder
}
type metadataRecorder struct{ next execution.Recorder }

func (r metadataRecorder) Record(e execution.Event) error {
	if r.next == nil {
		return fmt.Errorf("execution evidence recorder required")
	}
	data := map[string]string{"sha256": Hash(e.Data)}
	switch v := e.Data.(type) {
	case execution.ExecutionEnvironment:
		data["environment_id"] = v.ID
	case execution.ExecutionResult:
		data["environment_id"] = v.Environment.ID
		data["status"] = v.Status
	}
	e.Data = data
	return r.next.Record(e)
}
func (e *JSONEvaluator) Evaluate(ctx context.Context, c model.RepairContract, files map[string]string) ([]model.RepairCheck, error) {
	if e.Backend == nil || e.Recorder == nil {
		return nil, fmt.Errorf("isolated backend and evidence recorder required")
	}
	if err := ValidateContract(c); err != nil {
		return nil, err
	}
	if err := validateFiles(files); err != nil {
		return nil, err
	}
	results := make([]model.RepairCheck, 0, len(c.Cases))
	for _, check := range c.Cases {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		inputs := map[string][]byte{}
		for name, b := range files {
			inputs[name] = []byte(b)
		}
		inputs[".zds-input.json"] = check.Input
		limits := execution.DefaultLimits()
		limits.TimeoutSeconds = 10
		limits.ArtifactBytes = 256 << 10
		validation := []execution.Validation{{Name: "command-finished", Command: execution.Command{Argv: []string{"/bin/sh", "-c", ":"}}}}
		id := uuid.NewString()
		policy := execution.Policy{Version: "repair-v1", TenantID: c.TenantID, TaskID: id, Backend: e.Backend.Name(), Images: []string{c.Image}, Max: limits, Shell: true, Validation: validation}
		g, err := execution.NewGuardian(policy)
		if err != nil {
			return nil, err
		}
		manager, err := execution.NewManager(g, metadataRecorder{e.Recorder}, e.Backend)
		if err != nil {
			return nil, err
		}
		argv := append([]string{"/bin/sh", "-c", `exec "$@" < /workspace/.zds-input.json`, "repair-check"}, c.Command...)
		task := execution.TaskSpec{TaskID: id, TenantID: c.TenantID, WorkerID: "repair-candidate", WorkerRole: "candidate", Backend: e.Backend.Name(), Image: c.Image, Capabilities: execution.CapabilityPolicy{Shell: true, Network: execution.NetworkPolicy{Mode: "offline"}}, Limits: limits, Command: execution.Command{Argv: argv}, Inputs: inputs, Validation: validation}
		result, runErr := manager.Run(ctx, task)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Infrastructure, audit or cleanup failure never becomes an ordinary wrong
		// answer eligible for another repair. Even a passing program must be cleaned up.
		_, candidateFailed := runErr.(*execution.CommandExitError)
		if runErr != nil && !candidateFailed {
			return nil, fmt.Errorf("isolated verification did not complete: %w", runErr)
		}
		if (result.Status != "awaiting_review" && !candidateFailed) || result.CleanupError != "" || len(result.Commands) != 1 {
			return nil, fmt.Errorf("incomplete isolated verification")
		}
		command := result.Commands[0]
		row := model.RepairCheck{Name: check.Name, Expected: check.Expected, Reason: "output_mismatch"}
		if len(command.Stdout) <= 65536 && json.Valid([]byte(command.Stdout)) {
			row.Actual = json.RawMessage(command.Stdout)
		} else {
			row.Reason = "invalid_json"
		}
		row.Passed = command.ExitCode == 0 && !command.Truncated && JSONEqual(row.Actual, check.Expected)
		if row.Passed {
			row.Reason = "matched"
		} else if candidateFailed {
			row.Reason = "candidate_exit"
		}
		results = append(results, row)
	}
	return results, nil
}

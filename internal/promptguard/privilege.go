package promptguard

import (
	"context"
	"fmt"
	"slices"
)

// Intent represents structured, sanitized output from the quarantine LLM.
type Intent struct {
	Action     string            // validated action (must be in allowed list)
	Entities   map[string]string // extracted entities (key-value pairs)
	Confidence float64           // 0.0-1.0
	Raw        string            // original input preserved for audit only
}

// QuarantineFunc processes untrusted input and returns structured intent.
// This function should call an unprivileged LLM with zero tool access.
type QuarantineFunc func(ctx context.Context, input string) (*Intent, error)

// ExecuteFunc runs privileged actions based on sanitized intent.
// This function should call a privileged LLM with tool access.
type ExecuteFunc func(ctx context.Context, intent *Intent) (string, error)

// PrivilegeBoundary enforces separation between quarantine and privileged execution.
type PrivilegeBoundary struct {
	quarantine     QuarantineFunc
	execute        ExecuteFunc
	allowedActions []string
	pipeline       *Pipeline          // optional: scan at boundary crossings
	onCrossing     func(intent *Intent) // optional: log boundary crossings
}

// PrivilegeBoundaryOption configures the boundary.
type PrivilegeBoundaryOption func(*PrivilegeBoundary)

// WithAllowedActions sets the list of allowed intent actions.
func WithAllowedActions(actions []string) PrivilegeBoundaryOption {
	return func(pb *PrivilegeBoundary) {
		pb.allowedActions = actions
	}
}

// WithBoundaryPipeline attaches a scanning pipeline at boundary crossings.
func WithBoundaryPipeline(p *Pipeline) PrivilegeBoundaryOption {
	return func(pb *PrivilegeBoundary) {
		pb.pipeline = p
	}
}

// WithCrossingCallback sets a callback that fires on each boundary crossing.
func WithCrossingCallback(fn func(*Intent)) PrivilegeBoundaryOption {
	return func(pb *PrivilegeBoundary) {
		pb.onCrossing = fn
	}
}

// NewPrivilegeBoundary creates a privilege boundary with the given quarantine
// and execute functions.
func NewPrivilegeBoundary(quarantine QuarantineFunc, execute ExecuteFunc, opts ...PrivilegeBoundaryOption) *PrivilegeBoundary {
	pb := &PrivilegeBoundary{
		quarantine: quarantine,
		execute:    execute,
	}
	for _, opt := range opts {
		opt(pb)
	}
	return pb
}

// Process runs input through quarantine, validates the intent, then executes.
func (pb *PrivilegeBoundary) Process(ctx context.Context, input string) (string, error) {
	// 1. If pipeline exists, scan input first
	if pb.pipeline != nil {
		result := pb.pipeline.ScanInput(ctx, input)
		if result.Blocked {
			return "", fmt.Errorf("input blocked by pipeline scan (score=%.2f)", result.Score)
		}
	}

	// 2. Call quarantine to get intent
	intent, err := pb.quarantine(ctx, input)
	if err != nil {
		return "", fmt.Errorf("quarantine failed: %w", err)
	}

	// 3. Validate intent.Action is in allowedActions
	if len(pb.allowedActions) > 0 && !slices.Contains(pb.allowedActions, intent.Action) {
		return "", fmt.Errorf("action %q not in allowed actions", intent.Action)
	}

	// 4. If pipeline exists, scan intent (action + entities as text)
	if pb.pipeline != nil {
		intentText := intent.Action
		for k, v := range intent.Entities {
			intentText += " " + k + "=" + v
		}
		result := pb.pipeline.ScanInput(ctx, intentText)
		if result.Blocked {
			return "", fmt.Errorf("intent blocked by pipeline scan (score=%.2f)", result.Score)
		}
	}

	// 5. Call onCrossing callback if set
	if pb.onCrossing != nil {
		pb.onCrossing(intent)
	}

	// 6. Call execute with validated intent
	output, err := pb.execute(ctx, intent)
	if err != nil {
		return "", fmt.Errorf("execution failed: %w", err)
	}

	// 7. Return result
	return output, nil
}

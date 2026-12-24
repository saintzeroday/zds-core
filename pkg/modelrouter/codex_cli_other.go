//go:build !linux

package modelrouter

import (
	"context"
	"fmt"
)

func runCodexCLI(context.Context, *CodexCLIProvider, []Message, CompletionOptions) ([]byte, error) {
	return nil, fmt.Errorf("codex cli provider currently requires linux")
}

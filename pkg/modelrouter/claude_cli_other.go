//go:build !linux

package modelrouter

import (
	"context"
	"fmt"
)

func runClaudeCLI(context.Context, *ClaudeCLIProvider, []Message, CompletionOptions) ([]byte, error) {
	return nil, fmt.Errorf("claude cli provider currently requires linux")
}

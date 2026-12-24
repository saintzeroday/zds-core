//go:build !linux && !darwin

package cmd

import (
	"fmt"
	"os"
)

func openExecutionProtocolInput(string) (*os.File, error) {
	return nil, fmt.Errorf("execution protocol v1 file ownership unsupported on this platform")
}

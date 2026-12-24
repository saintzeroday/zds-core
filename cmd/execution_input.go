package cmd

import (
	"fmt"
	"io"

	"github.com/saintzeroday/zds-core/pkg/execution"
)

func readExecutionJSON(path string, max int64, value any) error {
	if max <= 0 {
		return fmt.Errorf("input byte limit must be positive")
	}
	file, err := openExecutionInput(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > max {
		return fmt.Errorf("input must be a bounded regular JSON file")
	}
	limited := &io.LimitedReader{R: file, N: max + 1}
	decodeErr := execution.Decode(limited, value)
	if limited.N == 0 {
		return fmt.Errorf("input exceeds its byte limit")
	}
	return decodeErr
}

//go:build !linux && !darwin

package cmd

import "os"

func openExecutionInput(path string) (*os.File, error) { return os.Open(path) }

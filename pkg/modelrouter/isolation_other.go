//go:build !linux

package modelrouter

import "context"

func newIsolatedProcessPlatform(IsolatedProcessConfig) (*IsolatedProcessProvider, error) {
	return nil, ErrIsolatedRuntime
}
func runIsolatedProcess(context.Context, context.CancelFunc, *IsolatedProcessProvider, []byte) ([]byte, error) {
	return nil, ErrIsolatedRuntime
}

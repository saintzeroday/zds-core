//go:build !linux

package cmd

func lockStaging(root string) (func(), error) { return nil, stagingDenied() }

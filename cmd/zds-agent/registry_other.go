//go:build !windows

package main

func registryAPIKey() (string, string) { return "", "" }

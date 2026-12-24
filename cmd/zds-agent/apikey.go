package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// agentKeyFile is the default protected file holding the server API key,
// beside the agent state file.
func agentKeyFile() string {
	return filepath.Join(filepath.Dir(agentStateFile()), "agent-api.key")
}

// resolveAgentAPIKey returns the server API key and where it came from
// (never the value): -api-key flag, ZDS_API_KEY, the key file, then (on
// Windows) the installer's protected registry value.
func resolveAgentAPIKey(flagKey, keyFile string) (key, source string, err error) {
	if flagKey != "" {
		return flagKey, "-api-key flag", nil
	}
	if env := os.Getenv("ZDS_API_KEY"); env != "" {
		return env, "ZDS_API_KEY", nil
	}
	if data, err := os.ReadFile(keyFile); err == nil {
		if k := strings.TrimSpace(string(data)); k != "" {
			return k, "key file " + keyFile, nil
		}
	} else if !os.IsNotExist(err) {
		return "", "", fmt.Errorf("reading %s: %w", keyFile, err)
	}
	if k, src := registryAPIKey(); k != "" {
		return k, src, nil
	}
	return "", "", fmt.Errorf("no API key: pass -api-key, set ZDS_API_KEY, or write it to %s", keyFile)
}

// splitAgentServiceArgs strips the install/uninstall toggles and any API key
// from args, returning the key separately so it can be stored in the
// protected key file instead of the service command line.
func splitAgentServiceArgs(args []string) (clean []string, apiKey string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--install", "-install", "--uninstall", "-uninstall":
			continue
		case "--api-key", "-api-key":
			if i+1 < len(args) {
				apiKey = args[i+1]
				i++
			}
			continue
		}
		if v, ok := strings.CutPrefix(a, "--api-key="); ok {
			apiKey = v
			continue
		}
		if v, ok := strings.CutPrefix(a, "-api-key="); ok {
			apiKey = v
			continue
		}
		clean = append(clean, a)
	}
	return clean, apiKey
}

// isPlaceholder reports installer placeholder values that must never be used.
func isPlaceholder(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "change_me", "changeme", "change-me", "[apikey]", "[server]":
		return true
	}
	return false
}

// hasSavedToken reports whether a previous enrollment left a per-agent token.
func hasSavedToken(statePath string) bool {
	st, err := loadState(statePath)
	return err == nil && st != nil && st.Token != ""
}

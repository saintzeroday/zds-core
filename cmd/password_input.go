package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// resolveCommandPassword reads an explicitly named environment variable without
// copying its value into flags, command arguments, diagnostics or configuration.
// Legacy --password remains available; new callers should use --password-env.
func resolveCommandPassword(cmd *cobra.Command, required bool) (string, error) {
	password, err := cmd.Flags().GetString("password")
	if err != nil {
		return "", fmt.Errorf("password input is not configured")
	}
	name, err := cmd.Flags().GetString("password-env")
	if err != nil {
		return "", fmt.Errorf("password environment input is not configured")
	}
	if cmd.Flags().Changed("password-env") {
		if cmd.Flags().Changed("password") || password != "" {
			return "", fmt.Errorf("use only one of --password or --password-env")
		}
		if !validPasswordEnvironmentName(name) {
			return "", fmt.Errorf("--password-env requires a valid environment variable name")
		}
		var found bool
		password, found = os.LookupEnv(name)
		if !found || password == "" {
			return "", fmt.Errorf("password environment variable is unset or empty")
		}
	}
	if password == "" && (required || cmd.Flags().Changed("password")) {
		return "", fmt.Errorf("provide --password-env or a nonempty --password")
	}
	return password, nil
}

func validPasswordEnvironmentName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for i, c := range []byte(name) {
		if c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return true
}

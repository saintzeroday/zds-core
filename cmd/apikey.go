// apikey.go resolves the server's internal API key (the operator/dashboard
// login secret — not an AI provider credential) and implements
// "zds-core apikey show|rotate".
//
// Resolution order for serve: --api-key flag, ZDS_API_KEY, the key file
// <data dir>/api.key, then a newly generated key written to that file with
// owner-only permissions. The key value is never logged; only its source.
package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/saintzeroday/zds-core/pkg/secfile"
	"github.com/spf13/cobra"
)

const (
	apiKeyFileName  = "api.key"
	apiKeyMinLength = 16
	apiKeyBytes     = 32
)

// apiKeyPath is the key file beside the database.
func apiKeyPath() string {
	return filepath.Join(filepath.Dir(dbPath), apiKeyFileName)
}

// validateAPIKey rejects known placeholder values and trivially short keys.
func validateAPIKey(key string) error {
	norm := strings.ToLower(strings.TrimSpace(key))
	switch norm {
	case "change_me", "changeme", "change-me", "[apikey]":
		return fmt.Errorf("API key %q is a placeholder; set a real secret or omit it to generate one", key)
	}
	if len(strings.TrimSpace(key)) < apiKeyMinLength {
		return fmt.Errorf("API key is too short (%d chars); use at least %d, or omit it to generate one", len(strings.TrimSpace(key)), apiKeyMinLength)
	}
	return nil
}

// resolveAPIKey returns the API key and a description of where it came from
// (never the value). created is true when a new key file was generated.
func resolveAPIKey(flagKey string) (key, source string, created bool, err error) {
	if flagKey != "" {
		return flagKey, "--api-key flag", false, validateAPIKey(flagKey)
	}
	if env := os.Getenv("ZDS_API_KEY"); env != "" {
		return env, "ZDS_API_KEY", false, validateAPIKey(env)
	}
	path := apiKeyPath()
	key, created, err = secfile.ReadOrCreateToken(path, apiKeyBytes)
	if err != nil {
		return "", "", false, fmt.Errorf("API key file %s: %w", path, err)
	}
	if err := validateAPIKey(key); err != nil {
		return "", "", false, fmt.Errorf("API key file %s: %w", path, err)
	}
	return key, "key file " + path, created, nil
}

var apikeyCmd = &cobra.Command{
	Use:   "apikey",
	Short: "Show or rotate the server's generated API key (dashboard/API login secret)",
}

var apikeyShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Print the API key stored in <data dir>/api.key",
	RunE: func(cmd *cobra.Command, _ []string) error {
		data, err := os.ReadFile(apiKeyPath())
		if err != nil {
			return fmt.Errorf("reading %s: %w (start serve once to generate it)", apiKeyPath(), err)
		}
		fmt.Println(strings.TrimSpace(string(data)))
		return nil
	},
}

var apikeyRotateCmd = &cobra.Command{
	Use:   "rotate",
	Short: "Replace the stored API key with a new random one",
	RunE: func(cmd *cobra.Command, _ []string) error {
		key, err := secfile.RandomHex(apiKeyBytes)
		if err != nil {
			return err
		}
		if err := secfile.Write(apiKeyPath(), []byte(key+"\n")); err != nil {
			return fmt.Errorf("writing %s: %w", apiKeyPath(), err)
		}
		fmt.Fprintf(os.Stderr, "[*] new API key written to %s\n", apiKeyPath())
		fmt.Fprintln(os.Stderr, "[*] restart the server and update agents; read it with: zds-core apikey show")
		return nil
	},
}

func init() {
	apikeyCmd.AddCommand(apikeyShowCmd, apikeyRotateCmd)
	rootCmd.AddCommand(apikeyCmd)
}

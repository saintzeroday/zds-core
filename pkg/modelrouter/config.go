package modelrouter

import (
	"fmt"
	"os"

	"encoding/json"
)

// Config is the top-level model router configuration, typically loaded from
// configs/models.json.
type Config struct {
	Rates     []RateCard                `json:"rate_cards,omitempty"`
	Providers map[string]ProviderConfig `json:"providers"`
	Fallbacks map[string][]string       `json:"fallback_chains"`
	Agents    map[string]AgentConfig    `json:"agents"`
	// ClassificationPolicy is trusted operator configuration. Non-public data
	// requires explicit provider eligibility; loading a file adds no defaults.
	ClassificationPolicy ClassificationPolicy `json:"classification_policy,omitempty"`
}

// ProviderConfig defines how to connect to a model provider.
type ProviderConfig struct {
	CLIExecutable string `json:"cli_executable,omitempty"` // trusted installed model CLI, never model-selected

	Isolated     *IsolatedProcessConfig `json:"isolated,omitempty"`
	APIKeyEnv    string                 `json:"api_key_env"`   // env var name holding the API key
	BaseURL      string                 `json:"base_url"`      // override base URL (Ollama, proxies)
	DefaultModel string                 `json:"default_model"` // model to use when none specified
	Enabled      bool                   `json:"enabled"`
}

// AgentConfig defines model routing for a named agent.
type AgentConfig struct {
	Model       string  `json:"model"`
	Fallback    string  `json:"fallback"` // fallback model name
	Temperature float64 `json:"temperature"`
	MaxTokens   int     `json:"max_tokens"`
}

// LoadConfig reads and parses a JSON config file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config %s: %w", path, err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config %s: %w", path, err)
	}

	return &cfg, nil
}

// APIKey reads the API key from the environment variable named in the config.
// Returns empty string if the env var is unset.
func (pc ProviderConfig) APIKey() string {
	if pc.APIKeyEnv == "" {
		return ""
	}
	return os.Getenv(pc.APIKeyEnv)
}

// DefaultConfig returns a sensible default configuration.
func DefaultConfig() *Config {
	return &Config{
		ClassificationPolicy: ClassificationPolicy{
			ClassificationPublic: {"anthropic", "openai", "gemini", "ollama"},
		},
		Providers: map[string]ProviderConfig{
			"anthropic": {
				APIKeyEnv:    "ANTHROPIC_API_KEY",
				DefaultModel: "claude-sonnet-4-6",
				Enabled:      true,
			},
			"openai": {
				APIKeyEnv:    "OPENAI_API_KEY",
				DefaultModel: "gpt-4o",
				Enabled:      true,
			},
			"gemini": {
				APIKeyEnv:    "GEMINI_API_KEY",
				DefaultModel: "gemini-2.5-flash",
				Enabled:      true,
			},
			"ollama": {
				BaseURL:      "http://localhost:11434",
				DefaultModel: "llama3",
				Enabled:      true,
			},
		},
		Fallbacks: map[string][]string{
			"default": {"anthropic", "openai", "ollama"},
			"cheap":   {"ollama", "openai"},
			"best":    {"anthropic", "openai", "gemini"},
		},
		Agents: map[string]AgentConfig{
			"threat-classifier": {
				Model:       "claude-sonnet-4-6",
				Fallback:    "gpt-4o",
				Temperature: 0.1,
				MaxTokens:   2048,
			},
			"general": {
				Model:       "gpt-4o",
				Fallback:    "claude-haiku-4-5",
				Temperature: 0.7,
				MaxTokens:   4096,
			},
		},
	}
}

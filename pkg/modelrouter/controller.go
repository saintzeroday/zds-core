package modelrouter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
)

// Controller provides a natural language interface to the model router.
// Users talk to it in plain English and it figures out what to do — no config
// files, no flags, no code changes.
type Controller struct {
	router       *Router
	config       *Config
	model        string // model used for intent parsing
	history      []Message
	historyScope *controllerHistoryScope
}

// NewController creates a controller that uses the given model for
// understanding user intent. Pick whichever model is available.
func NewController(router *Router, config *Config, intentModel string) *Controller {
	return &Controller{
		router: router,
		config: config,
		model:  intentModel,
		history: []Message{
			{Role: "system", Content: controllerSystemPrompt},
		},
	}
}

// Action is a parsed user intent with structured parameters.
type Action struct {
	Intent     string            `json:"intent"`
	Parameters map[string]string `json:"parameters"`
	Response   string            `json:"response"`
}

// Valid intents the controller can handle.
const (
	IntentClassify       = "classify"        // analyze a threat indicator
	IntentCompare        = "compare"         // send to multiple models, compare
	IntentSwitchModel    = "switch_model"    // change which model an agent uses
	IntentAddFallback    = "add_fallback"    // add a fallback provider
	IntentListProviders  = "list_providers"  // show available providers
	IntentListModels     = "list_models"     // show available models
	IntentSetTemperature = "set_temperature" // change temperature
	IntentStatus         = "status"          // show current config
	IntentHelp           = "help"            // explain capabilities
	IntentChat           = "chat"            // general conversation / unknown
	IntentExecute        = "execute"         // run a task with a specific model
)

// Handle takes natural language input and returns a natural language response,
// executing whatever the user asked for along the way.
func (c *Controller) Handle(ctx context.Context, input string) (response string, err error) {
	ctx = inferenceContext(ctx)
	defer func() {
		outcome := "executed"
		if err != nil {
			outcome = "failed"
		}
		if auditErr := c.router.RecordTaskOutcome(ctx, outcome, nil); auditErr != nil {
			response, err = "", errors.Join(err, auditErr)
		}
	}()
	if len(input) > controllerMaxMessageBytes {
		return "", fmt.Errorf("input exceeds %d bytes", controllerMaxMessageBytes)
	}
	// Exact, read-only command forms do not need an inference call. Natural
	// language variants continue through the model-backed intent parser.
	action, deterministic := deterministicReadOnlyAction(input)
	if deterministic {
		if err := ValidateClassification(ctx); err != nil {
			return "", fmt.Errorf("understanding request: %w", err)
		}
	} else {
		action, err = c.parseIntent(ctx, input)
		if err != nil {
			return "", fmt.Errorf("understanding request: %w", err)
		}
	}

	// Execute based on intent.
	switch action.Intent {
	case IntentListProviders:
		return c.handleListProviders(), nil
	case IntentListModels:
		return c.handleListModels(), nil
	case IntentStatus:
		return c.handleStatus(), nil
	case IntentHelp:
		return c.handleHelp(), nil
	case IntentSwitchModel:
		return c.handleSwitchModel(action.Parameters)
	case IntentAddFallback:
		return c.handleAddFallback(action.Parameters)
	case IntentSetTemperature:
		return c.handleSetTemperature(action.Parameters)
	case IntentClassify:
		return c.handleClassify(ctx, action.Parameters)
	case IntentCompare:
		return c.handleCompare(ctx, action.Parameters)
	case IntentExecute:
		return c.handleExecute(ctx, action.Parameters)
	case IntentChat:
		return action.Response, nil
	default:
		return action.Response, nil
	}
}

func deterministicReadOnlyAction(input string) (*Action, bool) {
	switch strings.ToLower(strings.TrimSpace(input)) {
	case "help", "/help":
		return &Action{Intent: IntentHelp}, true
	case "status", "/status":
		return &Action{Intent: IntentStatus}, true
	case "providers", "list providers", "/providers":
		return &Action{Intent: IntentListProviders}, true
	case "models", "list models", "/models":
		return &Action{Intent: IntentListModels}, true
	default:
		return nil, false
	}
}

// controllerHistoryScope binds retained context to its tenant, classification,
// and exact provider approvals. Changing policy starts a fresh conversation;
// an independent context must never silently declassify previously held data.
type controllerHistoryScope struct {
	tenant         string
	classification Classification
	classified     bool
	providers      map[string]bool
	scoped         bool
	isolated       *IsolatedProcessProvider
	manifestHash   string
}

func historyScopeFromContext(ctx context.Context) controllerHistoryScope {
	metadata, _ := ctx.Value(inferenceMetadataKey{}).(InferenceMetadata)
	classification, classified := ClassificationFromContext(ctx)
	providers, scoped := ctx.Value(providerAllowlistKey{}).(map[string]bool)
	isolated, _ := ctx.Value(isolatedProcessKey{}).(*IsolatedProcessProvider)
	_, manifestHash, _ := TaskContextFromContext(ctx)
	return controllerHistoryScope{metadata.TenantID, classification, classified, maps.Clone(providers), scoped, isolated, manifestHash}
}

func (c *Controller) parseIntent(ctx context.Context, input string) (*Action, error) {
	if err := ValidateClassification(ctx); err != nil {
		return nil, err
	}
	scope := historyScopeFromContext(ctx)
	if prior := c.historyScope; prior != nil && (prior.manifestHash != scope.manifestHash || prior.isolated != scope.isolated || prior.tenant != scope.tenant || prior.classification != scope.classification || prior.classified != scope.classified || prior.scoped != scope.scoped || !maps.Equal(prior.providers, scope.providers)) {
		return nil, fmt.Errorf("conversation policy or tenant changed; clear history or create a new controller")
	}
	if len(input) > controllerMaxMessageBytes {
		return nil, fmt.Errorf("input exceeds %d bytes", controllerMaxMessageBytes)
	}
	// Keep the stable system prefix and a bounded recent working context. The
	// controller history is not an archive or canonical project memory.
	history := append(append([]Message(nil), c.history...), Message{Role: "user", Content: input})
	history = trimControllerHistory(history)

	resp, err := c.router.Complete(ctx, history, CompletionOptions{
		Model:       c.model,
		MaxTokens:   512,
		Temperature: 0.1,
		JSONSchema:  controllerIntentSchema,
	})
	if err != nil {
		return nil, err
	}
	// Failed calls never accumulate user input. Retain complete exchanges only;
	// unexpectedly large provider output is returned without retaining the turn.
	if len(resp.Content) <= controllerMaxMessageBytes {
		c.history = trimControllerHistory(append(history, Message{Role: "assistant", Content: resp.Content}))
		c.historyScope = &scope
	}

	var action Action
	raw := strings.TrimSpace(resp.Content)
	raw = strings.TrimPrefix(raw, "```json")
	raw = strings.TrimPrefix(raw, "```")
	raw = strings.TrimSuffix(raw, "```")
	raw = strings.TrimSpace(raw)

	if err := json.Unmarshal([]byte(raw), &action); err != nil {
		// If structured output failed, treat as chat.
		return &Action{Intent: IntentChat, Response: resp.Content, Parameters: map[string]string{}}, nil
	}

	for key, value := range action.Parameters {
		if value == "" {
			delete(action.Parameters, key)
		}
	}
	return &action, nil
}

const (
	controllerMaxHistoryMessages = 21 // system instruction plus ten exchanges
	controllerMaxHistoryBytes    = 64 << 10
	controllerMaxMessageBytes    = 16 << 10
)

func trimControllerHistory(history []Message) []Message {
	size := 0
	for _, message := range history {
		size += len(message.Content)
	}
	for len(history) > 3 && (len(history) > controllerMaxHistoryMessages || size > controllerMaxHistoryBytes) {
		size -= len(history[1].Content) + len(history[2].Content)
		history = append([]Message{history[0]}, history[3:]...)
	}
	return history
}

func (c *Controller) handleListProviders() string {
	names := c.router.ProviderNames()
	if len(names) == 0 {
		return "No providers are currently registered. Set API keys and restart."
	}
	return fmt.Sprintf("Active providers: %s", strings.Join(names, ", "))
}

func (c *Controller) handleListModels() string {
	c.router.mu.RLock()
	defer c.router.mu.RUnlock()

	var lines []string
	for name, p := range c.router.providers {
		models := p.Models()
		lines = append(lines, fmt.Sprintf("  %s: %s", name, strings.Join(models, ", ")))
	}
	if len(lines) == 0 {
		return "No models available."
	}
	return "Available models:\n" + strings.Join(lines, "\n")
}

func (c *Controller) handleStatus() string {
	var sb strings.Builder
	sb.WriteString("Current configuration:\n\n")

	// Providers.
	sb.WriteString("Providers:\n")
	for name, pc := range c.config.Providers {
		status := "disabled"
		if pc.Enabled {
			if pc.APIKey() != "" || pc.BaseURL != "" {
				status = "active"
			} else {
				status = "enabled (no key)"
			}
		}
		sb.WriteString(fmt.Sprintf("  %s: %s (default: %s)\n", name, status, pc.DefaultModel))
	}

	// Fallback chains.
	sb.WriteString("\nFallback chains:\n")
	for name, chain := range c.config.Fallbacks {
		sb.WriteString(fmt.Sprintf("  %s: %s\n", name, strings.Join(chain, " → ")))
	}

	// Agent configs.
	sb.WriteString("\nAgent models:\n")
	for name, ac := range c.config.Agents {
		sb.WriteString(fmt.Sprintf("  %s: %s (fallback: %s, temp: %.1f)\n", name, ac.Model, ac.Fallback, ac.Temperature))
	}

	return sb.String()
}

func (c *Controller) handleHelp() string {
	return `You can talk to me naturally. Here's what I can do:

  "What providers are available?"     — list active AI providers
  "Show me the current config"        — display models, fallbacks, agents
  "Switch threat-classifier to GPT-4o" — change which model an agent uses
  "Add Ollama as a fallback"          — add a provider to the fallback chain
  "Classify this IP: 185.220.101.1"   — run threat classification
  "Compare Claude and GPT on this"    — send to multiple models, see both answers
  "Run this with the cheapest model"  — execute a task with a specific model
  "Set temperature to 0.3"            — adjust model creativity

Just tell me what you want. No commands to memorize.`
}

func (c *Controller) handleSwitchModel(params map[string]string) (string, error) {
	agent := params["agent"]
	model := params["model"]

	if agent == "" || model == "" {
		return "I need to know which agent and which model. Example: 'switch threat-classifier to gpt-4o'", nil
	}

	ac, ok := c.config.Agents[agent]
	if !ok {
		// Try fuzzy match.
		for name := range c.config.Agents {
			if strings.Contains(strings.ToLower(name), strings.ToLower(agent)) {
				agent = name
				ac = c.config.Agents[name]
				ok = true
				break
			}
		}
	}

	if !ok {
		available := make([]string, 0, len(c.config.Agents))
		for name := range c.config.Agents {
			available = append(available, name)
		}
		return fmt.Sprintf("I don't know an agent called %q. Available: %s", agent, strings.Join(available, ", ")), nil
	}

	oldModel := ac.Model
	ac.Model = model
	c.config.Agents[agent] = ac

	return fmt.Sprintf("Switched %s from %s to %s.", agent, oldModel, model), nil
}

func (c *Controller) handleAddFallback(params map[string]string) (string, error) {
	chain := params["chain"]
	provider := params["provider"]

	if chain == "" {
		chain = "default"
	}
	if provider == "" {
		return "Which provider should I add? Example: 'add ollama to the default fallback chain'", nil
	}

	existing := c.config.Fallbacks[chain]
	// Check if already present.
	for _, p := range existing {
		if p == provider {
			return fmt.Sprintf("%s is already in the %s fallback chain.", provider, chain), nil
		}
	}

	c.config.Fallbacks[chain] = append(existing, provider)
	c.router.SetFallbackChain(chain, c.config.Fallbacks[chain])

	return fmt.Sprintf("Added %s to the %s chain. Order: %s",
		provider, chain, strings.Join(c.config.Fallbacks[chain], " → ")), nil
}

func (c *Controller) handleSetTemperature(params map[string]string) (string, error) {
	agent := params["agent"]
	tempStr := params["temperature"]

	if tempStr == "" {
		return "What temperature? Example: 'set threat-classifier temperature to 0.3'", nil
	}

	temp, err := strconv.ParseFloat(strings.TrimSpace(tempStr), 64)
	if err != nil {
		return fmt.Sprintf("I couldn't parse %q as a number.", tempStr), nil
	}

	if math.IsNaN(temp) || math.IsInf(temp, 0) || temp < 0 || temp > 2 {
		return "Temperature should be between 0.0 and 2.0.", nil
	}

	if agent == "" {
		// Apply to all agents.
		for name, ac := range c.config.Agents {
			ac.Temperature = temp
			c.config.Agents[name] = ac
		}
		return fmt.Sprintf("Set temperature to %.1f for all agents.", temp), nil
	}

	ac, ok := c.config.Agents[agent]
	if !ok {
		return fmt.Sprintf("No agent named %q.", agent), nil
	}
	ac.Temperature = temp
	c.config.Agents[agent] = ac
	return fmt.Sprintf("Set %s temperature to %.1f.", agent, temp), nil
}

func (c *Controller) handleClassify(ctx context.Context, params map[string]string) (string, error) {
	indicator := params["indicator"]
	if indicator == "" {
		indicator = params["target"]
	}
	if indicator == "" {
		return "What should I classify? Give me an IP address or domain.", nil
	}

	model := params["model"]
	if model == "" {
		if ac, ok := c.config.Agents["threat-classifier"]; ok {
			model = ac.Model
		}
	}
	if model == "" {
		model = c.model
	}

	classifyPrompt := fmt.Sprintf(`Classify this network indicator for threat intelligence: %s

Provide: risk score (0-100), infrastructure type, behavioral tags, confidence level, and a brief explanation of your reasoning.`, indicator)

	resp, err := c.router.Complete(ctx, []Message{
		{Role: "system", Content: "You are a threat intelligence analyst. Classify network indicators concisely."},
		{Role: "user", Content: classifyPrompt},
	}, CompletionOptions{
		Model:     model,
		MaxTokens: 1024,
	})
	if err != nil {
		return "", fmt.Errorf("classification failed: %w", err)
	}

	return fmt.Sprintf("[%s via %s, %dms]\n\n%s",
		resp.Model, resp.Provider, resp.Latency.Milliseconds(), resp.Content), nil
}

func (c *Controller) handleCompare(ctx context.Context, params map[string]string) (string, error) {
	ctx = inferenceContext(ctx)
	prompt := params["prompt"]
	if prompt == "" {
		prompt = params["query"]
	}
	if prompt == "" {
		return "What should I compare across models? Give me a prompt.", nil
	}

	messages := []Message{
		{Role: "user", Content: prompt},
	}

	var results []string
	var failures []error
	c.router.mu.RLock()
	providers := make(map[string]Provider, len(c.router.providers))
	for k, v := range c.router.providers {
		providers[k] = v
	}
	c.router.mu.RUnlock()

	names := make([]string, 0, len(providers))
	for name := range providers {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		p := providers[name]
		if !ProviderAllowed(ctx, name) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		models := p.Models()
		if len(models) == 0 {
			continue
		}
		resp, err := c.router.complete(ctx, name, messages, CompletionOptions{
			Model:     models[0],
			MaxTokens: 512,
		})
		if err != nil {
			if errors.Is(err, ErrInferenceLedger) {
				return strings.Join(results, "\n\n"), err
			}
			failures = append(failures, err)
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return "", err
			}
			results = append(results, fmt.Sprintf("--- %s: ERROR: %v ---", name, err))
			continue
		}

		content := resp.Content
		if len(content) > 500 {
			content = content[:500] + "..."
		}
		tokens := "usage not reported"
		if validUsage(resp.Usage) {
			tokens = fmt.Sprintf("%d tokens", resp.Usage.TotalTokens)
		}
		results = append(results, fmt.Sprintf("--- %s (%s) [%dms, %s] ---\n%s",
			name, resp.Model, resp.Latency.Milliseconds(), tokens, content))
	}

	if len(results) == 0 {
		return "", fmt.Errorf("no eligible comparison providers")
	}
	return strings.Join(results, "\n\n"), errors.Join(failures...)
}

func (c *Controller) handleExecute(ctx context.Context, params map[string]string) (string, error) {
	prompt := params["prompt"]
	if prompt == "" {
		prompt = params["task"]
	}
	if prompt == "" {
		return "What should I run? Tell me the task.", nil
	}

	model := params["model"]
	if model == "" {
		model = c.model
	}

	resp, err := c.router.Complete(ctx, []Message{
		{Role: "user", Content: prompt},
	}, CompletionOptions{
		Model:     model,
		MaxTokens: 2048,
	})
	if err != nil {
		return "", err
	}

	return fmt.Sprintf("[%s via %s, %dms]\n\n%s",
		resp.Model, resp.Provider, resp.Latency.Milliseconds(), resp.Content), nil
}

// ClearHistory resets the conversation context.
func (c *Controller) ClearHistory() {
	c.historyScope = nil
	c.history = []Message{
		{Role: "system", Content: controllerSystemPrompt},
	}
}

const controllerSystemPrompt = `You are the ZDS AI router controller. Users talk to you in plain English and you figure out what they want to do with the AI system.

Your job is to parse their intent into a structured action. You MUST respond with valid JSON matching the schema.

Available intents:
- "classify" — user wants to analyze a threat indicator (IP, domain). Parameters: "indicator" (the IP/domain), "model" (optional, which model to use)
- "compare" — user wants to send the same prompt to multiple models. Parameters: "prompt" (what to send)
- "switch_model" — user wants to change which model an agent uses. Parameters: "agent" (agent name), "model" (new model name)
- "add_fallback" — user wants to add a provider to a fallback chain. Parameters: "chain" (chain name, default "default"), "provider" (provider to add)
- "list_providers" — user wants to see available providers. No parameters needed.
- "list_models" — user wants to see available models. No parameters needed.
- "set_temperature" — user wants to change creativity. Parameters: "agent" (optional), "temperature" (value)
- "status" — user wants to see current configuration. No parameters needed.
- "help" — user wants to know what they can do. No parameters needed.
- "execute" — user wants to run a specific task/prompt with a model. Parameters: "prompt" (the task), "model" (optional)
All parameter keys in the schema are required; use an empty string for each unused key.
- "chat" — general conversation that doesn't map to an action. Parameters: empty. Put your reply in "response".

Model name hints:
- Claude / Anthropic → "claude-sonnet-4-6" or "claude-opus-4-6"
- GPT / OpenAI / ChatGPT → "gpt-4o" or "gpt-4o-mini"
- Gemini / Google → "gemini-2.5-flash"
- Ollama / local → "llama3" or "mistral"
- "cheapest" / "cheap" → "ollama" provider or "gpt-4o-mini"
- "best" / "smartest" → "claude-opus-4-6"
- "fastest" → "gemini-2.5-flash" or "gpt-4o-mini"

Be smart about fuzzy matching. "use claude for everything" means switch_model. "what can you do" means help. "how's it set up" means status.`

var controllerIntentSchema = json.RawMessage(`{
		"type": "object",
		"properties": {
			"intent": {
				"type": "string",
				"enum": ["classify", "compare", "switch_model", "add_fallback", "list_providers", "list_models", "set_temperature", "status", "help", "chat", "execute"]
			},
			"parameters": {
				"type": "object",
				"properties": {
 "indicator":{"type":"string"}, "model":{"type":"string"}, "prompt":{"type":"string"},
 "agent":{"type":"string"}, "chain":{"type":"string"}, "provider":{"type":"string"}, "temperature":{"type":"string"}
 },
 "required":["indicator","model","prompt","agent","chain","provider","temperature"],
 "additionalProperties": false
			},
			"response": {
				"type": "string",
				"description": "A natural language response to show the user. For chat intent, this is the full reply. For action intents, this is a brief confirmation of what you understood."
			}
		},
		"required": ["intent", "parameters", "response"],
		"additionalProperties": false
	}`)

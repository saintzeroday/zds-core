package modelrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

const IsolatedProcessProviderName = "isolated_process"
const isolatedIPCBytes = 1 << 20

var ErrIsolatedRuntime = errors.New("isolated runtime unavailable or failed")

// IsolatedProcessConfig is trusted operator configuration, never model output.
// Executable must implement the documented Core JSON IPC; this is not an Ollama
// adapter. Only the executable, model file and system library directories are
// mounted. Model loading is CPU-only; no devices or runtime downloads are added.
type IsolatedProcessConfig struct {
	Executable        string   `json:"executable"`
	ModelFile         string   `json:"model_file"`
	ModelID           string   `json:"model_id"`
	Args              []string `json:"args,omitempty"`
	TimeoutSeconds    int      `json:"timeout_seconds"`
	CPUSeconds        int      `json:"cpu_seconds"`
	AddressSpaceBytes uint64   `json:"address_space_bytes"`
}

// IsolatedProcessProvider owns pinned read-only executable/model descriptors.
// Close it when finished. Configuration is private and frozen at construction;
// every request independently enforces the sandbox before delivering stdin.
type IsolatedProcessProvider struct {
	mu         sync.RWMutex
	config     IsolatedProcessConfig
	executable *os.File
	model      *os.File
	slot       chan struct{}
}

func NewIsolatedProcessProvider(config IsolatedProcessConfig) (*IsolatedProcessProvider, error) {
	if config.ModelID == "" || len(config.ModelID) > 128 || strings.ContainsAny(config.ModelID, "\r\n\x00") {
		return nil, fmt.Errorf("isolated model identifier is invalid")
	}
	if config.TimeoutSeconds == 0 {
		config.TimeoutSeconds = 30
	}
	if config.CPUSeconds == 0 {
		config.CPUSeconds = 10
	}
	if config.AddressSpaceBytes == 0 {
		config.AddressSpaceBytes = 4 << 30
	}
	if config.TimeoutSeconds < 1 || config.TimeoutSeconds > 120 || config.CPUSeconds < 1 || config.CPUSeconds > 120 || config.AddressSpaceBytes < 256<<20 || config.AddressSpaceBytes > 64<<30 {
		return nil, fmt.Errorf("isolated runtime resource bounds are invalid")
	}
	if len(config.Args) > 16 {
		return nil, fmt.Errorf("isolated runtime has too many arguments")
	}
	argBytes := 0
	for _, arg := range config.Args {
		argBytes += len(arg)
		if strings.ContainsRune(arg, 0) {
			return nil, fmt.Errorf("invalid isolated runtime argument")
		}
	}
	if argBytes > 4096 {
		return nil, fmt.Errorf("isolated runtime arguments exceed budget")
	}
	config.Args = append([]string(nil), config.Args...)
	return newIsolatedProcessPlatform(config)
}

func (p *IsolatedProcessProvider) Name() string { return IsolatedProcessProviderName }
func (p *IsolatedProcessProvider) Models() []string {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return []string{p.config.ModelID}
}
func (p *IsolatedProcessProvider) ready() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.executable != nil && p.model != nil && p.slot != nil
}
func (p *IsolatedProcessProvider) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var err error
	if p.executable != nil {
		err = p.executable.Close()
		p.executable = nil
	}
	if p.model != nil {
		err = errors.Join(err, p.model.Close())
		p.model = nil
	}
	return err
}

// IsolatedProcessRequest is version 1 of Core's single-request JSON IPC.
// ModelPath is always the sandbox path /model/weights, never a host path.
type IsolatedProcessRequest struct {
	Version   int               `json:"version"`
	ModelPath string            `json:"model_path"`
	ModelID   string            `json:"model_id"`
	Messages  []Message         `json:"messages"`
	Options   CompletionOptions `json:"options"`
}

type IsolatedProcessUsage struct {
	PromptTokens     *int `json:"prompt_tokens"`
	CompletionTokens *int `json:"completion_tokens"`
	TotalTokens      *int `json:"total_tokens"`
}

// IsolatedProcessResponse intentionally has no tool calls. The runtime must
// return exactly one JSON response, then exit; stdout is not a log channel.
type IsolatedProcessResponse struct {
	Version    int                   `json:"version"`
	Content    *string               `json:"content"`
	StopReason string                `json:"stop_reason"`
	Usage      *IsolatedProcessUsage `json:"usage,omitempty"`
}

func (p *IsolatedProcessProvider) Complete(ctx context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	if !p.ready() {
		return nil, ErrIsolatedRuntime
	}
	select {
	case p.slot <- struct{}{}:
		defer func() { <-p.slot }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.executable == nil || p.model == nil {
		return nil, ErrIsolatedRuntime
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.Model == "" {
		opts.Model = p.config.ModelID
	}
	if opts.Model != p.config.ModelID || len(opts.Tools) != 0 {
		return nil, fmt.Errorf("isolated model or tool request is unsupported")
	}
	if opts.MaxTokens == 0 {
		opts.MaxTokens = 1024
	}
	if opts.MaxTokens < 1 || opts.MaxTokens > 8192 {
		return nil, fmt.Errorf("isolated output token budget is invalid")
	}
	if len(messages) == 0 || len(messages) > 64 || len(opts.JSONSchema) > 64<<10 || len(opts.Stop) > 16 {
		return nil, fmt.Errorf("isolated request exceeds budget")
	}
	size := len(opts.JSONSchema)
	for _, m := range messages {
		size += len(m.Role) + len(m.Content)
		if size > isolatedIPCBytes/4 {
			return nil, fmt.Errorf("isolated request exceeds budget")
		}
	}
	for _, stop := range opts.Stop {
		size += len(stop)
		if size > isolatedIPCBytes/4 {
			return nil, fmt.Errorf("isolated request exceeds budget")
		}
	}
	input, err := json.Marshal(IsolatedProcessRequest{Version: 1, ModelPath: "/model/weights", ModelID: p.config.ModelID, Messages: messages, Options: opts})
	if err != nil || len(input) > isolatedIPCBytes {
		return nil, fmt.Errorf("invalid or oversized isolated request")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(p.config.TimeoutSeconds)*time.Second)
	defer cancel()
	output, err := runIsolatedProcess(ctx, cancel, p, input)
	if err != nil {
		return nil, err
	}
	var response IsolatedProcessResponse
	if !decodeIsolatedJSON(output, &response) || response.Version != 1 || response.Content == nil || *response.Content == "" {
		return nil, fmt.Errorf("invalid isolated runtime response")
	}
	usage := Usage{}
	if u := response.Usage; u != nil {
		if u.PromptTokens == nil || u.CompletionTokens == nil || u.TotalTokens == nil {
			return nil, fmt.Errorf("incomplete isolated usage counters")
		}
		input, output, total := *u.PromptTokens, *u.CompletionTokens, *u.TotalTokens
		if input < 0 || output < 0 || total < 0 || int64(total)-int64(input) != int64(output) {
			return nil, fmt.Errorf("invalid isolated usage counters")
		}
		usage = Usage{Reported: true, PromptTokens: input, CompletionTokens: output, TotalTokens: total}
	}
	return &CompletionResponse{Content: *response.Content, Model: p.config.ModelID, Provider: p.Name(), StopReason: response.StopReason, Usage: usage}, nil
}

func decodeIsolatedJSON(data []byte, out any) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil {
		return false
	}
	return decoder.Decode(new(any)) == io.EOF
}

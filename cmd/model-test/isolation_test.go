package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/saintzeroday/zds-core/cmd/internal/inferenceisolation"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

func TestRegisterProvidersUsesOnlyBoundIsolatedRuntime(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux isolation constructor")
	}
	for _, tool := range []string{"/usr/bin/bwrap", "/usr/bin/prlimit"} {
		if _, err := os.Stat(tool); err != nil {
			t.Skip("sandbox tools unavailable")
		}
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	modelPath := filepath.Join(t.TempDir(), "model")
	if err := os.WriteFile(modelPath, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := modelrouter.DefaultConfig()
	name := modelrouter.IsolatedProcessProviderName
	cfg.Providers[name] = modelrouter.ProviderConfig{Enabled: true, Isolated: &modelrouter.IsolatedProcessConfig{Executable: executable, ModelFile: modelPath, ModelID: "synthetic-model"}}
	cfg.ClassificationPolicy[modelrouter.ClassificationOfflineOnly] = []string{name, "gemini"}
	requested := "OFFLINE_ONLY"
	ctx, p, err := inferenceisolation.Prepare(context.Background(), cfg, &requested)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	router := modelrouter.NewRouter(nil)
	registered := registerProviders(ctx, router, cfg, p)
	if len(registered) != 1 || registered[0].name != name || registered[0].defaultModel != "synthetic-model" {
		t.Fatalf("wrong registrations: %+v", registered)
	}
	if names := router.ProviderNames(); len(names) != 1 || names[0] != name {
		t.Fatalf("other providers registered: %v", names)
	}
	p.Close()
	if _, err := router.Complete(ctx, []modelrouter.Message{{Role: "user", Content: "synthetic"}}, modelrouter.CompletionOptions{Model: "synthetic-model"}); err == nil {
		t.Fatal("bound provider replaced")
	}
}

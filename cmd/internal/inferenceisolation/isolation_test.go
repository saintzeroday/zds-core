package inferenceisolation

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

func TestPrepareIsolationPolicyBeforeFiles(t *testing.T) {
	requested := "OFFLINE_ONLY"
	cfg := modelrouter.DefaultConfig()
	cfg.Providers[modelrouter.IsolatedProcessProviderName] = modelrouter.ProviderConfig{Enabled: true, Isolated: &modelrouter.IsolatedProcessConfig{Executable: "/must-not-open/runtime", ModelFile: "/must-not-open/model", ModelID: "synthetic"}}
	for _, parent := range []context.Context{context.Background(), modelrouter.WithProviderAllowlist(context.Background(), nil)} {
		ctx, p, err := Prepare(parent, cfg, &requested)
		if err == nil || p != nil || modelrouter.ValidateClassification(ctx) == nil || modelrouter.ProviderAllowed(ctx, "openai") {
			t.Fatal("unapproved isolated setup accepted")
		}
	}
}

func TestPrepareExactRuntimeAndNoCloudApproval(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux runtime construction fixture")
	}
	for _, tool := range []string{"/usr/bin/bwrap", "/usr/bin/prlimit"} {
		if _, err := os.Stat(tool); err != nil {
			t.Skip("required sandbox tooling unavailable")
		}
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	model := filepath.Join(t.TempDir(), "synthetic-model")
	if err := os.WriteFile(model, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	name := modelrouter.IsolatedProcessProviderName
	cfg := modelrouter.DefaultConfig()
	cfg.Providers[name] = modelrouter.ProviderConfig{Enabled: true, DefaultModel: "synthetic", Isolated: &modelrouter.IsolatedProcessConfig{Executable: executable, ModelFile: model, ModelID: "synthetic"}}
	cfg.ClassificationPolicy[modelrouter.ClassificationOfflineOnly] = []string{name, "openai"}
	requested := "OFFLINE_ONLY"
	ctx, p, err := Prepare(context.Background(), cfg, &requested)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if modelrouter.ValidateClassification(ctx) != nil || !modelrouter.ProviderAllowed(ctx, name) || modelrouter.ProviderAllowed(ctx, "openai") || p.Models()[0] != "synthetic" {
		t.Fatal("runtime approval widened")
	}
	denied := modelrouter.WithProviderAllowlist(context.Background(), []string{"openai"})
	ctx, other, err := Prepare(denied, cfg, &requested)
	if err == nil || other != nil || modelrouter.ProviderAllowed(ctx, name) {
		t.Fatal("parent restriction bypassed")
	}
}

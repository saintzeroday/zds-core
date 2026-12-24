//go:build linux

package modelrouter

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func isolatedTestProvider(t *testing.T, mode string) *IsolatedProcessProvider {
	t.Helper()
	for _, path := range []string{isolationBwrap, isolationPrlimit} {
		if _, err := os.Stat(path); err != nil {
			t.Skip("real bubblewrap/prlimit unavailable; isolated runtime remains fail-closed")
		}
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	modelPath := filepath.Join(t.TempDir(), "synthetic-model")
	if err := os.WriteFile(modelPath, []byte("synthetic-model"), 0600); err != nil {
		t.Fatal(err)
	}
	provider, err := NewIsolatedProcessProvider(IsolatedProcessConfig{Executable: executable, ModelFile: modelPath, ModelID: "synthetic-model", Args: []string{"-test.run=^TestIsolatedRuntimeChild$", "--", mode}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { provider.Close() })
	return provider
}

func TestIsolatedClassificationBindsConcreteInstance(t *testing.T) {
	p := isolatedTestProvider(t, "probe")
	other := isolatedTestProvider(t, "probe")
	policy := ClassificationPolicy{ClassificationOfflineOnly: {IsolatedProcessProviderName, "cloud"}}
	ctx, err := WithIsolatedClassification(context.Background(), ClassificationOfflineOnly, policy, p)
	if err != nil {
		t.Fatal(err)
	}
	if ValidateClassification(ctx) != nil || !ProviderAllowed(ctx, p.Name()) || ProviderAllowed(ctx, "cloud") {
		t.Fatal("isolated policy widened approval")
	}
	if isolatedProviderAllowed(ctx, p) != nil || isolatedProviderAllowed(ctx, other) == nil || isolatedProviderAllowed(ctx, &evaluationRecorder{Provider: p}) == nil {
		t.Fatal("runtime identity check bypassed")
	}
	if isolatedGuardAllowed(ctx, true) == nil || isolatedGuardAllowed(ctx, false) != nil {
		t.Fatal("scanners escaped isolation policy")
	}
	if _, err := WithIsolatedClassification(ctx, ClassificationOfflineOnly, policy, other); err == nil {
		t.Fatal("nested runtime changed")
	}
	denied, err := WithIsolatedClassification(ctx, ClassificationRestricted, policy, p)
	if err == nil {
		t.Fatal("classification changed")
	}
	if _, err := WithIsolatedClassification(denied, ClassificationOfflineOnly, policy, p); err == nil {
		t.Fatal("denial repaired")
	}
	narrow := WithProviderAllowlist(ctx, nil)
	narrow, err = WithIsolatedClassification(narrow, ClassificationOfflineOnly, policy, p)
	if err != nil || ProviderAllowed(narrow, p.Name()) {
		t.Fatal("empty parent scope widened")
	}
	p.Close()
	if isolatedProviderAllowed(ctx, p) == nil {
		t.Fatal("closed runtime approved")
	}
}

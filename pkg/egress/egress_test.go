package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

func fixture(t *testing.T) (Policy, Metadata, map[string]EndpointEvidence) {
	t.Helper()
	return Policy{modelrouter.ClassificationInternal: {"research": {
			Providers:      map[string]string{"cloud": "cloud-v1", "ollama": "local-v1"},
			RequireConsent: true, RequireLocal: true, RequireOffline: true, RequireRetention: true,
		}}}, Metadata{modelrouter.ClassificationInternal, "research", true}, map[string]EndpointEvidence{
			"cloud":  {BindingID: "cloud-v1", Verified: true, RetentionApproved: true},
			"ollama": {BindingID: "local-v1", Verified: true, Local: true, Offline: true, RetentionApproved: true},
		}
}

func TestApplyRequirements(t *testing.T) {
	tests := []struct {
		name   string
		change func(Policy, *Metadata, map[string]EndpointEvidence)
		reason Reason
		allow  bool
	}{
		{"verified local isolated endpoint", nil, Allowed, true},
		{"missing consent", func(_ Policy, m *Metadata, _ map[string]EndpointEvidence) { m.Consented = false }, ConsentMissing, false},
		{"unknown classification", func(_ Policy, m *Metadata, _ map[string]EndpointEvidence) { m.Classification = "unknown" }, PolicyMissing, false},
		{"empty classification", func(_ Policy, m *Metadata, _ map[string]EndpointEvidence) { m.Classification = "" }, PolicyMissing, false},
		{"unknown destination", func(_ Policy, m *Metadata, _ map[string]EndpointEvidence) { m.Destination = "other" }, PolicyMissing, false},
		{"empty destination", func(_ Policy, m *Metadata, _ map[string]EndpointEvidence) { m.Destination = "" }, PolicyMissing, false},
		{"missing policy", func(p Policy, _ *Metadata, _ map[string]EndpointEvidence) {
			delete(p, modelrouter.ClassificationInternal)
		}, PolicyMissing, false},
		{"missing evidence", func(_ Policy, _ *Metadata, e map[string]EndpointEvidence) { delete(e, "ollama") }, NoEligible, false},
		{"untrusted local assertion", func(_ Policy, _ *Metadata, e map[string]EndpointEvidence) {
			v := e["ollama"]
			v.Verified = false
			e["ollama"] = v
		}, NoEligible, false},
		{"false locality from provider name", func(_ Policy, _ *Metadata, e map[string]EndpointEvidence) {
			v := e["ollama"]
			v.Local = false
			e["ollama"] = v
		}, NoEligible, false},
		{"local is not offline", func(_ Policy, _ *Metadata, e map[string]EndpointEvidence) {
			v := e["ollama"]
			v.Offline = false
			e["ollama"] = v
		}, NoEligible, false},
		{"missing retention", func(_ Policy, _ *Metadata, e map[string]EndpointEvidence) {
			v := e["ollama"]
			v.RetentionApproved = false
			e["ollama"] = v
		}, NoEligible, false},
		{"wrong endpoint binding", func(_ Policy, _ *Metadata, e map[string]EndpointEvidence) {
			v := e["ollama"]
			v.BindingID = "other-config"
			e["ollama"] = v
		}, NoEligible, false},
		{"empty expected binding", func(p Policy, m *Metadata, _ map[string]EndpointEvidence) {
			p[m.Classification][m.Destination].Providers["ollama"] = ""
		}, NoEligible, false},
		{"nil providers", func(p Policy, m *Metadata, _ map[string]EndpointEvidence) {
			p[m.Classification][m.Destination] = Requirements{}
		}, NoEligible, false},
		{"empty providers", func(p Policy, m *Metadata, _ map[string]EndpointEvidence) {
			p[m.Classification][m.Destination] = Requirements{Providers: map[string]string{}}
		}, NoEligible, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, m, e := fixture(t)
			if tt.change != nil {
				tt.change(p, &m, e)
			}
			ctx, d, err := Apply(context.Background(), p, m, e)
			if d.Reason != tt.reason || (err == nil) != tt.allow {
				t.Fatalf("decision = %+v, error = %v", d, err)
			}
			if !tt.allow && !errors.Is(err, ErrDenied) {
				t.Errorf("error = %v, want ErrDenied", err)
			}
			wantCount := 0
			if tt.allow {
				wantCount = 1
			}
			if d.Eligible != wantCount {
				t.Errorf("eligible = %d, want %d", d.Eligible, wantCount)
			}
			for _, name := range []string{"ollama", "cloud", "unknown", ""} {
				if got := modelrouter.ProviderAllowed(ctx, name); got != (tt.allow && name == "ollama") {
					t.Errorf("provider %q allowed = %v", name, got)
				}
			}
		})
	}
}

func TestApplyTrustedRemotePolicy(t *testing.T) {
	p, m, e := fixture(t)
	p[m.Classification][m.Destination] = Requirements{Providers: map[string]string{"cloud": "cloud-v1"}}
	m.Consented = false // This explicitly configured destination does not require consent.
	ctx, d, err := Apply(context.Background(), p, m, e)
	if err != nil || d.Eligible != 1 || !modelrouter.ProviderAllowed(ctx, "cloud") || modelrouter.ProviderAllowed(ctx, "ollama") {
		t.Fatalf("decision = %+v, error = %v", d, err)
	}
	// Verification is still mandatory even when no locality or retention flags apply.
	ctx, _, err = Apply(context.Background(), p, m, nil)
	if err == nil || modelrouter.ProviderAllowed(ctx, "cloud") {
		t.Fatal("missing evidence allowed remote egress")
	}
}

func TestApplyNestedScopes(t *testing.T) {
	p, m, e := fixture(t)
	root := context.Background()
	if !modelrouter.ProviderAllowed(root, "anything") {
		t.Fatal("legacy omitted allowlist changed")
	}
	for _, names := range [][]string{nil, {}, {"cloud"}} {
		parent := modelrouter.WithProviderAllowlist(root, names)
		ctx, d, err := Apply(parent, p, m, e)
		if err == nil || d.Eligible != 0 || modelrouter.ProviderAllowed(ctx, "ollama") {
			t.Fatal("adapter widened parent")
		}
		child := modelrouter.WithProviderAllowlist(ctx, []string{"ollama", "cloud"})
		if modelrouter.ProviderAllowed(child, "ollama") || modelrouter.ProviderAllowed(child, "cloud") {
			t.Fatal("denied scope was widened")
		}
	}
	ctx, _, err := Apply(root, p, m, e)
	if err != nil {
		t.Fatal(err)
	}
	p[m.Classification][m.Destination] = Requirements{Providers: map[string]string{"cloud": "cloud-v1", "ollama": "local-v1"}}
	child, d, err := Apply(ctx, p, m, e)
	if err != nil || d.Eligible != 1 || modelrouter.ProviderAllowed(child, "cloud") {
		t.Fatal("nested adapter widened scope")
	}
	p[modelrouter.ClassificationPublic] = p[m.Classification]
	m.Classification = modelrouter.ClassificationPublic
	child, d, err = Apply(ctx, p, m, e)
	if err == nil || d.Reason != ScopeDenied || modelrouter.ProviderAllowed(child, "ollama") {
		t.Fatal("nested reclassification allowed")
	}
}

func TestApplyInvalidAndIsolatedClassifications(t *testing.T) {
	for _, class := range []modelrouter.Classification{"invented", "", modelrouter.ClassificationRestricted, modelrouter.ClassificationOfflineOnly} {
		t.Run(string(class), func(t *testing.T) {
			p, m, e := fixture(t)
			p[class] = p[m.Classification] // Even a policy entry cannot invent a Core class/capability.
			m.Classification = class
			ctx, d, err := Apply(context.Background(), p, m, e)
			if err == nil || d.Reason != ScopeDenied || modelrouter.ProviderAllowed(ctx, "ollama") {
				t.Fatal("unsupported classification allowed")
			}
		})
	}
}

func TestApplyImmutableInputsAndContext(t *testing.T) {
	p, m, e := fixture(t)
	before, _ := json.Marshal([]any{p, m, e})
	type traceKey struct{}
	parent, cancel := context.WithCancel(context.WithValue(context.Background(), traceKey{}, "synthetic-trace"))
	ctx, d, err := Apply(parent, p, m, e)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal([]any{p, m, e})
	if !reflect.DeepEqual(before, after) {
		t.Fatal("inputs mutated")
	}
	delete(p[m.Classification][m.Destination].Providers, "ollama")
	e["ollama"] = EndpointEvidence{}
	d.Eligible = 999
	if !modelrouter.ProviderAllowed(ctx, "ollama") || !modelrouter.ProviderAllowed(parent, "unknown") {
		t.Fatal("snapshot or parent changed")
	}
	if ctx.Value(traceKey{}) != "synthetic-trace" {
		t.Fatal("trace lost")
	}
	cancel()
	if ctx.Err() != context.Canceled {
		t.Fatal("cancellation lost")
	}
}

func TestDecisionDoesNotEchoSensitiveMetadata(t *testing.T) {
	secret := "sk-" + strings.Repeat("S", 24)
	for _, field := range []string{"classification", "destination", "binding", "provider", "success"} {
		t.Run(field, func(t *testing.T) {
			p, m, e := fixture(t)
			switch field {
			case "classification":
				m.Classification = modelrouter.Classification(secret)
			case "destination":
				m.Destination = secret
			case "binding":
				v := e["ollama"]
				v.BindingID = secret
				e["ollama"] = v
			case "provider":
				p[m.Classification][m.Destination] = Requirements{Providers: map[string]string{secret: "binding"}}
			case "success":
				p[m.Classification][secret] = p[m.Classification][m.Destination]
				m.Destination = secret
			}
			_, d, err := Apply(context.Background(), p, m, e)
			encoded, marshalErr := json.Marshal(d)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			if strings.Contains(fmt.Sprintf("%+v %v %s", d, err, encoded), secret) {
				t.Fatal("raw input leaked in decision/error")
			}
		})
	}
}

func TestRedactTextPatternsAndGaps(t *testing.T) {
	tests := []struct {
		name, text string
		match      bool
	}{
		{"aws access", "AKIA" + strings.Repeat("A", 16), true},
		{"aws secret", "aws_secret_access_key=" + strings.Repeat("a", 40), true},
		{"github", "ghp_" + strings.Repeat("g", 36), true},
		{"slack", "xoxb-" + strings.Repeat("s", 12), true},
		{"google", "AIza" + strings.Repeat("g", 35), true},
		{"openai shape", "sk-" + strings.Repeat("o", 24), true},
		{"anthropic shape", "sk-ant-" + strings.Repeat("a", 24), true},
		{"salesforce", "sf_token=" + strings.Repeat("f", 24), true},
		{"private key header and body", "-----BEGIN PRIVATE KEY-----\nSYNTHETIC_BODY\n-----END PRIVATE KEY-----", true},
		{"jwt", "eyJ" + strings.Repeat("a", 12) + "." + strings.Repeat("b", 12) + "." + strings.Repeat("c", 12), true},
		{"generic", "password=" + strings.Repeat("p", 16), true},
		{"plain", "synthetic public text", false},
		{"pii gap", "Synthetic Person, person@example.invalid, 123-45-6789", false},
		{"short credential gap", "password=short", false},
		{"encoded secret gap", "cGFzc3dvcmQ9c3ludGhldGljMTIzNDU2", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, matched := RedactText(tt.text)
			if matched != tt.match {
				t.Fatalf("matched = %v, want %v", matched, tt.match)
			}
			if matched && got != "[redacted: possible credential]" {
				t.Fatal("whole-text suppression failed")
			}
			if !matched && got != tt.text {
				t.Fatal("unmatched input changed")
			}
		})
	}
}

func TestConcurrentReadOnlyCalls(t *testing.T) {
	p, m, e := fixture(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				ctx, d, err := Apply(context.Background(), p, m, e)
				if err != nil || d.Eligible != 1 || !modelrouter.ProviderAllowed(ctx, "ollama") {
					t.Error("inconsistent decision")
				}
				if _, matched := RedactText("password=synthetic123456"); !matched {
					t.Error("missing match")
				}
			}
		}()
	}
	wg.Wait()
}

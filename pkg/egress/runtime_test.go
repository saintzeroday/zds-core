package egress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

func runtimeTestPolicy() RuntimePolicy {
	return RuntimePolicy{TenantID: 7, Environment: "staging-local", Destinations: []string{"staging-nmap"}, Audit: func(context.Context, RuntimeDecision) error { return nil }, Authorize: func(context.Context, string) error { return nil }}
}

func runtimeTestGate(t *testing.T, p RuntimePolicy) *RuntimeGate {
	t.Helper()
	g, err := NewRuntimeGate(p)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestRuntimePrivacyDenials(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload []byte
		class   modelrouter.Classification
	}{
		{"unknown-class", []byte("fixture"), "UNKNOWN"},
		{"missing-class", []byte("fixture"), ""},
		{"confidential", []byte("fixture"), modelrouter.ClassificationConfidential},
		{"customer", []byte("fixture"), modelrouter.ClassificationCustomer},
		{"restricted", []byte("fixture"), modelrouter.ClassificationRestricted},
		{"offline", []byte("fixture"), modelrouter.ClassificationOfflineOnly},
		{"short-secret", []byte("password=synthetic"), modelrouter.ClassificationPublic},
		{"one-byte-secret", []byte("password=a"), modelrouter.ClassificationPublic},
		{"two-byte-json-secret", []byte(`{"password":"ab"}`), modelrouter.ClassificationPublic},
		{"json-secret", []byte(`{"password":"synthetic-value"}`), modelrouter.ClassificationPublic},
		{"json-embedded-secret", []byte(`{"evidence":"{\"password\":\"synthetic-value\"}"}`), modelrouter.ClassificationPublic},
		{"key", []byte("-----BEGIN PRIVATE KEY-----"), modelrouter.ClassificationPublic},
		{"encoded-json-email", []byte(`{"evidence":"fixture\u0040example.test"}`), modelrouter.ClassificationPublic},
		{"encoded-json-secret", []byte(`{"evidence":"password\u003dsynthetic"}`), modelrouter.ClassificationPublic},
		{"encoded-xml-email", []byte(`<service product="fixture&#64;example.test"/>`), modelrouter.ClassificationPublic},
		{"encoded-xml-secret", []byte(`<service product="password&#x3d;synthetic"/>`), modelrouter.ClassificationPublic},
		{"oversize", []byte(strings.Repeat("x", (1<<20)+1)), modelrouter.ClassificationPublic},
		{"invalid-utf8", []byte{0xff}, modelrouter.ClassificationPublic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := runtimeTestPolicy()
			authCalls := 0
			var events []RuntimeDecision
			p.Authorize = func(context.Context, string) error { authCalls++; return nil }
			p.Audit = func(_ context.Context, d RuntimeDecision) error { events = append(events, d); return nil }
			out, err := runtimeTestGate(t, p).Prepare(context.Background(), 7, "staging-local", "staging-nmap", tc.class, tc.payload)
			if !errors.Is(err, ErrDenied) || out != nil || authCalls != 0 || len(events) != 1 || events[0].Action != "deny" || events[0].SHA256 != "" {
				t.Fatalf("privacy did not deny before authority: out=%q err=%v calls=%d events=%+v", out, err, authCalls, events)
			}
		})
	}
}

func TestRuntimePrivacyScopeAndContext(t *testing.T) {
	valid, err := modelrouter.WithClassification(context.Background(), modelrouter.ClassificationInternal, modelrouter.ClassificationPolicy{modelrouter.ClassificationInternal: {}})
	if err != nil {
		t.Fatal(err)
	}
	invalid, _ := modelrouter.WithClassification(context.Background(), "unknown", nil)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name             string
		ctx              context.Context
		tenant           int64
		env, destination string
		class            modelrouter.Classification
	}{
		{"tenant", context.Background(), 8, "staging-local", "staging-nmap", modelrouter.ClassificationPublic},
		{"environment", context.Background(), 7, "production", "staging-nmap", modelrouter.ClassificationPublic},
		{"destination", context.Background(), 7, "staging-local", "unapproved-target", modelrouter.ClassificationPublic},
		{"relabel", valid, 7, "staging-local", "staging-nmap", modelrouter.ClassificationPublic},
		{"invalid-context", invalid, 7, "staging-local", "staging-nmap", modelrouter.ClassificationPublic},
		{"canceled", canceled, 7, "staging-local", "staging-nmap", modelrouter.ClassificationPublic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := runtimeTestGate(t, runtimeTestPolicy())
			if out, err := g.Prepare(tc.ctx, tc.tenant, tc.env, tc.destination, tc.class, []byte("fixture")); !errors.Is(err, ErrDenied) || out != nil {
				t.Fatal("scope/context bypass")
			}
		})
	}
	g := runtimeTestGate(t, runtimeTestPolicy())
	if _, err := g.Prepare(valid, 7, "staging-local", "staging-nmap", modelrouter.ClassificationInternal, []byte("fixture")); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimePrivacyRedactionAuditAndOrder(t *testing.T) {
	p := runtimeTestPolicy()
	var order []string
	var event RuntimeDecision
	p.Audit = func(_ context.Context, d RuntimeDecision) error {
		order = append(order, "audit")
		event = d
		return nil
	}
	p.Authorize = func(_ context.Context, d string) error {
		order = append(order, "authority")
		if d != "staging-nmap" {
			t.Fatal("wrong authority scope")
		}
		return nil
	}
	g := runtimeTestGate(t, p)
	payload := []byte(`{"contact":"fixture@example.test"}`)
	out, err := g.Prepare(context.Background(), 7, "staging-local", "staging-nmap", modelrouter.ClassificationPublic, payload)
	if err != nil || string(out) != `{"contact":"redacted-pii"}` || event.Action != "redact" || strings.Join(order, ",") != "audit,authority" {
		t.Fatalf("out=%q event=%+v order=%v err=%v", out, event, order, err)
	}
	sum := sha256.Sum256(out)
	if event.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("audit digest does not bind approved output")
	}
	raw, _ := json.Marshal(event)
	if bytes.Contains(raw, []byte("fixture@example.test")) {
		t.Fatal("audit contains plaintext PII")
	}
	if !bytes.Contains(payload, []byte("fixture@example.test")) {
		t.Fatal("caller input modified")
	}
	for _, fail := range []string{"audit", "authority"} {
		t.Run(fail, func(t *testing.T) {
			p := runtimeTestPolicy()
			called := false
			p.Audit = func(context.Context, RuntimeDecision) error {
				if fail == "audit" {
					return errors.New("private detail")
				}
				return nil
			}
			p.Authorize = func(context.Context, string) error { called = true; return errors.New("private detail") }
			out, err := runtimeTestGate(t, p).Prepare(context.Background(), 7, "staging-local", "staging-nmap", modelrouter.ClassificationPublic, []byte("fixture"))
			if out != nil || !errors.Is(err, ErrDenied) || strings.Contains(err.Error(), "private detail") || fail == "audit" && called {
				t.Fatal("dependency failure did not fail closed")
			}
		})
	}
}

func TestRuntimePrivacyTokenRestoration(t *testing.T) {
	p := runtimeTestPolicy()
	p.TokenizePII = true
	restoreAllowed := false
	p.Authorize = func(_ context.Context, d string) error {
		if d == "restore" && !restoreAllowed {
			return ErrDenied
		}
		return nil
	}
	g := runtimeTestGate(t, p)
	out, err := g.Prepare(context.Background(), 7, "staging-local", "staging-nmap", modelrouter.ClassificationPublic, []byte("fixture@example.test"))
	if err != nil || !strings.HasPrefix(string(out), "pii-") || bytes.Contains(out, []byte("@")) {
		t.Fatalf("tokenization: %q %v", out, err)
	}
	if value, err := g.Restore(context.Background(), string(out)); err == nil || value != "" {
		t.Fatal("unauthorized restoration")
	}
	restoreAllowed = true
	if value, err := g.Restore(context.Background(), string(out)); err != nil || value != "fixture@example.test" {
		t.Fatalf("restore %q %v", value, err)
	}
	if value, err := g.Restore(context.Background(), "unknown"); err == nil || value != "" {
		t.Fatal("unknown token restored")
	}
	if value, err := runtimeTestGate(t, p).Restore(context.Background(), string(out)); err == nil || value != "" {
		t.Fatal("new process-local map retained token")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if value, err := g.Restore(canceled, string(out)); err == nil || value != "" {
		t.Fatal("canceled restoration returned PII")
	}
	p.Audit = func(context.Context, RuntimeDecision) error { return errors.New("private detail") }
	g.policy.Audit = p.Audit
	if value, err := g.Restore(context.Background(), string(out)); err == nil || value != "" {
		t.Fatal("unaudited restoration returned PII")
	}
}

func TestRuntimePrivacyTokenBound(t *testing.T) {
	p := runtimeTestPolicy()
	p.TokenizePII = true
	var last RuntimeDecision
	p.Audit = func(_ context.Context, d RuntimeDecision) error { last = d; return nil }
	g := runtimeTestGate(t, p)
	for range 256 {
		if _, err := g.Prepare(context.Background(), 7, "staging-local", "staging-nmap", modelrouter.ClassificationPublic, []byte("fixture@example.test")); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := g.Prepare(context.Background(), 7, "staging-local", "staging-nmap", modelrouter.ClassificationPublic, []byte("fixture@example.test")); err == nil || out != nil || last.Action != "deny" {
		t.Fatalf("map bound denial/audit: %+v %v", last, err)
	}
}

func TestRuntimePrivacyConfigurationAndCopies(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*RuntimePolicy)
	}{{"tenant", func(p *RuntimePolicy) { p.TenantID = 0 }}, {"environment", func(p *RuntimePolicy) { p.Environment = "production" }}, {"audit", func(p *RuntimePolicy) { p.Audit = nil }}, {"authority", func(p *RuntimePolicy) { p.Authorize = nil }}, {"destinations", func(p *RuntimePolicy) { p.Destinations = nil }}, {"duplicate", func(p *RuntimePolicy) { p.Destinations = []string{"one", "one"} }}, {"empty", func(p *RuntimePolicy) { p.Destinations = []string{""} }}} {
		t.Run(tc.name, func(t *testing.T) {
			p := runtimeTestPolicy()
			tc.change(&p)
			if _, err := NewRuntimeGate(p); err == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
	p := runtimeTestPolicy()
	g := runtimeTestGate(t, p)
	p.Destinations[0] = "unapproved"
	if _, err := g.Prepare(context.Background(), 7, "staging-local", "unapproved", modelrouter.ClassificationPublic, []byte("fixture")); err == nil {
		t.Fatal("caller widened policy")
	}
	in := []byte("fixture")
	out, err := g.Prepare(context.Background(), 7, "staging-local", "staging-nmap", modelrouter.ClassificationPublic, in)
	if err != nil {
		t.Fatal(err)
	}
	out[0] = 'X'
	if string(in) != "fixture" {
		t.Fatal("output aliases caller input")
	}
	var nilGate *RuntimeGate
	if _, err := nilGate.Prepare(context.Background(), 7, "staging-local", "staging-nmap", modelrouter.ClassificationPublic, in); err == nil {
		t.Fatal("nil gate accepted")
	}
}

func TestRuntimePrivacyConcurrentTokens(t *testing.T) {
	p := runtimeTestPolicy()
	p.TokenizePII = true
	g := runtimeTestGate(t, p)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := g.Prepare(context.Background(), 7, "staging-local", "staging-nmap", modelrouter.ClassificationPublic, []byte("fixture@example.test"))
			if err != nil {
				t.Error(err)
				return
			}
			if got, err := g.Restore(context.Background(), string(out)); err != nil || got != "fixture@example.test" {
				t.Error("concurrent restore failed")
			}
		}()
	}
	wg.Wait()
}

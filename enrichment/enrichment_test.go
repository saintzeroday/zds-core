package enrichment

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// mockEnricher sets a field in enrichments for testing.
type mockEnricher struct {
	name      string
	typ       string
	fieldKey  string
	fieldVal  any
	shouldErr bool
	delay     time.Duration
}

func (m *mockEnricher) Name() string { return m.name }
func (m *mockEnricher) Type() string { return m.typ }
func (m *mockEnricher) Enrich(ctx context.Context, data *EnrichmentData) error {
	if m.delay > 0 {
		select {
		case <-time.After(m.delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if m.shouldErr {
		return fmt.Errorf("mock enricher error")
	}
	if data.Enrichments == nil {
		data.Enrichments = make(map[string]any)
	}
	data.Enrichments[m.fieldKey] = m.fieldVal
	return nil
}

func newMockFactory(fieldKey string, fieldVal any, shouldErr bool, delay time.Duration) EnricherFactory {
	return func(config map[string]string) (Enricher, error) {
		return &mockEnricher{
			name:      "mock_" + fieldKey,
			typ:       "mock_" + fieldKey,
			fieldKey:  fieldKey,
			fieldVal:  fieldVal,
			shouldErr: shouldErr,
			delay:     delay,
		}, nil
	}
}

func TestNewEngine(t *testing.T) {
	t.Helper()
	e := NewEngine()
	if e == nil {
		t.Fatal("NewEngine() returned nil")
	}
	if len(e.enrichers) != 0 {
		t.Errorf("NewEngine() enrichers = %d, want 0", len(e.enrichers))
	}
	if len(e.chains) != 0 {
		t.Errorf("NewEngine() chains = %d, want 0", len(e.chains))
	}
}

func TestRegisterEnricher(t *testing.T) {
	e := NewEngine()
	e.RegisterEnricher("test_type", newMockFactory("test", "val", false, 0))
	e.mu.RLock()
	defer e.mu.RUnlock()
	if _, ok := e.enrichers["test_type"]; !ok {
		t.Error("RegisterEnricher() did not register the enricher")
	}
}

func TestAddChain(t *testing.T) {
	tests := []struct {
		name    string
		config  ChainConfig
		wantErr bool
	}{
		{
			name: "valid chain",
			config: ChainConfig{
				Name:    "test-chain",
				Trigger: "finding.created",
				Steps: []Step{
					{Name: "step1", Type: "ioc_lookup"},
				},
				OnFailure: "continue",
			},
			wantErr: false,
		},
		{
			name: "missing name",
			config: ChainConfig{
				Trigger: "finding.created",
				Steps:   []Step{{Name: "s", Type: "t"}},
			},
			wantErr: true,
		},
		{
			name: "missing trigger",
			config: ChainConfig{
				Name:  "test",
				Steps: []Step{{Name: "s", Type: "t"}},
			},
			wantErr: true,
		},
		{
			name: "no steps",
			config: ChainConfig{
				Name:    "test",
				Trigger: "finding.created",
			},
			wantErr: true,
		},
		{
			name: "invalid on_failure",
			config: ChainConfig{
				Name:      "test",
				Trigger:   "finding.created",
				Steps:     []Step{{Name: "s", Type: "t"}},
				OnFailure: "invalid",
			},
			wantErr: true,
		},
		{
			name: "step missing name",
			config: ChainConfig{
				Name:    "test",
				Trigger: "finding.created",
				Steps:   []Step{{Type: "t"}},
			},
			wantErr: true,
		},
		{
			name: "step missing type",
			config: ChainConfig{
				Name:    "test",
				Trigger: "finding.created",
				Steps:   []Step{{Name: "s"}},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := NewEngine()
			err := e.AddChain(tt.config)
			if (err != nil) != tt.wantErr {
				t.Errorf("AddChain() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && len(e.ListChains()) != 1 {
				t.Error("AddChain() did not add chain")
			}
		})
	}
}

func TestRunChain(t *testing.T) {
	e := NewEngine()
	e.RegisterEnricher("mock_a", newMockFactory("field_a", "value_a", false, 0))
	e.RegisterEnricher("mock_b", newMockFactory("field_b", "value_b", false, 0))

	err := e.AddChain(ChainConfig{
		Name:    "test-chain",
		Trigger: "finding.created",
		Steps: []Step{
			{Name: "step_a", Type: "mock_a"},
			{Name: "step_b", Type: "mock_b"},
		},
		OnFailure: "continue",
	})
	if err != nil {
		t.Fatalf("AddChain() error = %v", err)
	}

	data := &EnrichmentData{
		TenantID:   1,
		SourceType: "finding",
		SourceID:   "f-1",
		Fields:     map[string]any{"src_ip": "10.0.0.1"},
	}

	result, err := e.Run(context.Background(), "test-chain", data)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if result.ChainName != "test-chain" {
		t.Errorf("Run() ChainName = %s, want test-chain", result.ChainName)
	}
	if result.StepsCompleted != 2 {
		t.Errorf("Run() StepsCompleted = %d, want 2", result.StepsCompleted)
	}
	if result.StepsTotal != 2 {
		t.Errorf("Run() StepsTotal = %d, want 2", result.StepsTotal)
	}
	if v, ok := result.FinalData.Enrichments["field_a"]; !ok || v != "value_a" {
		t.Error("Run() did not set field_a enrichment")
	}
	if v, ok := result.FinalData.Enrichments["field_b"]; !ok || v != "value_b" {
		t.Error("Run() did not set field_b enrichment")
	}
}

func TestRunChainTimeout(t *testing.T) {
	e := NewEngine()
	e.RegisterEnricher("slow", newMockFactory("slow_field", "val", false, 5*time.Second))

	err := e.AddChain(ChainConfig{
		Name:    "timeout-chain",
		Trigger: "finding.created",
		Steps: []Step{
			{Name: "slow_step", Type: "slow", Timeout: 50 * time.Millisecond},
		},
		OnFailure: "continue",
	})
	if err != nil {
		t.Fatalf("AddChain() error = %v", err)
	}

	data := &EnrichmentData{
		Fields:      map[string]any{},
		Enrichments: map[string]any{},
	}

	result, err := e.Run(context.Background(), "timeout-chain", data)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(result.StepResults) != 1 {
		t.Fatalf("Run() step results = %d, want 1", len(result.StepResults))
	}
	if result.StepResults[0].Success {
		t.Error("Run() expected step to fail due to timeout")
	}
	if result.StepsCompleted != 0 {
		t.Errorf("Run() StepsCompleted = %d, want 0", result.StepsCompleted)
	}
}

func TestRunChainStopOnFailure(t *testing.T) {
	e := NewEngine()
	e.RegisterEnricher("fail", newMockFactory("x", "x", true, 0))
	e.RegisterEnricher("ok", newMockFactory("y", "y", false, 0))

	err := e.AddChain(ChainConfig{
		Name:    "stop-chain",
		Trigger: "finding.created",
		Steps: []Step{
			{Name: "fail_step", Type: "fail"},
			{Name: "ok_step", Type: "ok"},
		},
		OnFailure: "stop",
	})
	if err != nil {
		t.Fatalf("AddChain() error = %v", err)
	}

	data := &EnrichmentData{
		Fields:      map[string]any{},
		Enrichments: map[string]any{},
	}

	result, err := e.Run(context.Background(), "stop-chain", data)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(result.StepResults) != 1 {
		t.Errorf("Run() step results = %d, want 1 (chain should stop after failure)", len(result.StepResults))
	}
	if _, ok := data.Enrichments["y"]; ok {
		t.Error("Run() should not have run second step after stop")
	}
}

func TestRunChainContinueOnFailure(t *testing.T) {
	e := NewEngine()
	e.RegisterEnricher("fail", newMockFactory("x", "x", true, 0))
	e.RegisterEnricher("ok", newMockFactory("after_fail", "success", false, 0))

	err := e.AddChain(ChainConfig{
		Name:    "continue-chain",
		Trigger: "finding.created",
		Steps: []Step{
			{Name: "fail_step", Type: "fail"},
			{Name: "ok_step", Type: "ok"},
		},
		OnFailure: "continue",
	})
	if err != nil {
		t.Fatalf("AddChain() error = %v", err)
	}

	data := &EnrichmentData{
		Fields:      map[string]any{},
		Enrichments: map[string]any{},
	}

	result, err := e.Run(context.Background(), "continue-chain", data)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(result.StepResults) != 2 {
		t.Errorf("Run() step results = %d, want 2", len(result.StepResults))
	}
	if v, ok := data.Enrichments["after_fail"]; !ok || v != "success" {
		t.Error("Run() should have continued after failure and set after_fail")
	}
	if len(data.Errors) == 0 {
		t.Error("Run() should have recorded error from failed step")
	}
}

func TestRunForTrigger(t *testing.T) {
	e := NewEngine()
	e.RegisterEnricher("mock_a", newMockFactory("chain1_field", "v1", false, 0))
	e.RegisterEnricher("mock_b", newMockFactory("chain2_field", "v2", false, 0))

	_ = e.AddChain(ChainConfig{
		Name:    "chain-1",
		Trigger: "finding.created",
		Steps:   []Step{{Name: "s1", Type: "mock_a"}},
	})
	_ = e.AddChain(ChainConfig{
		Name:    "chain-2",
		Trigger: "finding.created",
		Steps:   []Step{{Name: "s2", Type: "mock_b"}},
	})
	_ = e.AddChain(ChainConfig{
		Name:    "chain-3",
		Trigger: "event.ingested",
		Steps:   []Step{{Name: "s3", Type: "mock_a"}},
	})

	data := &EnrichmentData{
		Fields:      map[string]any{},
		Enrichments: map[string]any{},
	}

	results, err := e.RunForTrigger(context.Background(), "finding.created", data)
	if err != nil {
		t.Fatalf("RunForTrigger() error = %v", err)
	}
	if len(results) != 2 {
		t.Errorf("RunForTrigger() results = %d, want 2", len(results))
	}
}

func TestIOCLookupEnricher(t *testing.T) {
	tests := []struct {
		name    string
		fields  map[string]any
		config  map[string]string
		wantIOC bool
	}{
		{
			name:   "matching src_ip",
			fields: map[string]any{"src_ip": "198.51.100.1"},
			config: map[string]string{
				"known_bad": "198.51.100.1",
				"source":    "threat_feed",
				"severity":  "critical",
				"tags":      "c2,apt",
			},
			wantIOC: true,
		},
		{
			name:    "no match",
			fields:  map[string]any{"src_ip": "10.0.0.1"},
			config:  map[string]string{"known_bad": "198.51.100.1"},
			wantIOC: false,
		},
		{
			name:    "matching domain",
			fields:  map[string]any{"domain": "evil.example.com"},
			config:  map[string]string{"known_bad": "evil.example.com", "source": "blocklist"},
			wantIOC: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enricher := &IOCLookupEnricher{config: tt.config}
			data := &EnrichmentData{Fields: tt.fields}
			err := enricher.Enrich(context.Background(), data)
			if err != nil {
				t.Fatalf("Enrich() error = %v", err)
			}
			got, ok := data.Enrichments["ioc_match"]
			if !ok {
				t.Fatal("Enrich() did not set ioc_match")
			}
			if b, ok := got.(bool); !ok || b != tt.wantIOC {
				t.Errorf("Enrich() ioc_match = %v, want %v", got, tt.wantIOC)
			}
		})
	}
}

func TestAssetContextEnricher(t *testing.T) {
	enricher := &AssetContextEnricher{
		config: map[string]string{
			"criticality":        "critical",
			"asset_type":         "server",
			"network_zone":       "dmz",
			"is_internet_facing": "true",
		},
	}
	data := &EnrichmentData{
		Fields: map[string]any{"ip_address": "203.0.113.50"},
	}
	err := enricher.Enrich(context.Background(), data)
	if err != nil {
		t.Fatalf("Enrich() error = %v", err)
	}
	checks := map[string]any{
		"asset_criticality":  "critical",
		"asset_type":         "server",
		"network_zone":       "dmz",
		"is_internet_facing": true,
	}
	for k, want := range checks {
		got, ok := data.Enrichments[k]
		if !ok {
			t.Errorf("Enrich() missing enrichment %s", k)
			continue
		}
		if got != want {
			t.Errorf("Enrich() %s = %v, want %v", k, got, want)
		}
	}
}

func TestGeoIPEnricher(t *testing.T) {
	tests := []struct {
		name        string
		fields      map[string]any
		wantCountry string
	}{
		{
			name:        "private 10.x",
			fields:      map[string]any{"src_ip": "10.0.0.1"},
			wantCountry: "internal",
		},
		{
			name:        "private 192.168.x",
			fields:      map[string]any{"ip_address": "192.168.1.1"},
			wantCountry: "internal",
		},
		{
			name:        "private 172.16.x",
			fields:      map[string]any{"dst_ip": "172.16.0.1"},
			wantCountry: "internal",
		},
		{
			name:        "public ip",
			fields:      map[string]any{"src_ip": "8.8.8.8"},
			wantCountry: "unknown",
		},
		{
			name:        "no ip field",
			fields:      map[string]any{"hostname": "server1"},
			wantCountry: "unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enricher := &GeoIPEnricher{config: nil}
			data := &EnrichmentData{Fields: tt.fields}
			err := enricher.Enrich(context.Background(), data)
			if err != nil {
				t.Fatalf("Enrich() error = %v", err)
			}
			got, ok := data.Enrichments["geo_country"]
			if !ok {
				t.Fatal("Enrich() did not set geo_country")
			}
			if got != tt.wantCountry {
				t.Errorf("Enrich() geo_country = %v, want %v", got, tt.wantCountry)
			}
		})
	}
}

func TestRiskScoreEnricher(t *testing.T) {
	tests := []struct {
		name        string
		fields      map[string]any
		enrichments map[string]any
		wantScore   float64
	}{
		{
			name:        "no factors",
			fields:      map[string]any{},
			enrichments: map[string]any{},
			wantScore:   0,
		},
		{
			name:   "ioc match only",
			fields: map[string]any{},
			enrichments: map[string]any{
				"ioc_match": true,
			},
			wantScore: 30,
		},
		{
			name:   "critical asset + internet facing",
			fields: map[string]any{},
			enrichments: map[string]any{
				"asset_criticality":  "critical",
				"is_internet_facing": true,
			},
			wantScore: 40,
		},
		{
			name:   "all factors critical severity",
			fields: map[string]any{"severity": "critical"},
			enrichments: map[string]any{
				"ioc_match":          true,
				"asset_criticality":  "critical",
				"is_internet_facing": true,
			},
			wantScore: 90,
		},
		{
			name:        "high severity only",
			fields:      map[string]any{"severity": "high"},
			enrichments: map[string]any{},
			wantScore:   10,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enricher := &RiskScoreEnricher{config: nil}
			data := &EnrichmentData{
				Fields:      tt.fields,
				Enrichments: tt.enrichments,
			}
			err := enricher.Enrich(context.Background(), data)
			if err != nil {
				t.Fatalf("Enrich() error = %v", err)
			}
			if data.RiskScore != tt.wantScore {
				t.Errorf("Enrich() RiskScore = %v, want %v", data.RiskScore, tt.wantScore)
			}
		})
	}
}

func TestCacheGetSet(t *testing.T) {
	c := NewCache(10)

	c.Set("key1", "value1", time.Minute)
	val, ok := c.Get("key1")
	if !ok {
		t.Fatal("Get() returned false for existing key")
	}
	if val != "value1" {
		t.Errorf("Get() = %v, want value1", val)
	}

	_, ok = c.Get("nonexistent")
	if ok {
		t.Error("Get() returned true for nonexistent key")
	}
}

func TestCacheExpiry(t *testing.T) {
	c := NewCache(10)
	c.Set("expire-me", "val", 10*time.Millisecond)

	// Should exist immediately
	_, ok := c.Get("expire-me")
	if !ok {
		t.Fatal("Get() returned false for freshly set key")
	}

	time.Sleep(20 * time.Millisecond)

	_, ok = c.Get("expire-me")
	if ok {
		t.Error("Get() returned true for expired key")
	}
}

func TestCacheLRU(t *testing.T) {
	c := NewCache(3)

	c.Set("a", 1, time.Minute)
	c.Set("b", 2, time.Minute)
	c.Set("c", 3, time.Minute)

	if c.Size() != 3 {
		t.Errorf("Size() = %d, want 3", c.Size())
	}

	// Adding a 4th should evict "a" (oldest)
	c.Set("d", 4, time.Minute)

	if c.Size() != 3 {
		t.Errorf("Size() = %d, want 3", c.Size())
	}
	if _, ok := c.Get("a"); ok {
		t.Error("Get(a) should return false after LRU eviction")
	}
	if _, ok := c.Get("b"); !ok {
		t.Error("Get(b) should return true")
	}
	if _, ok := c.Get("d"); !ok {
		t.Error("Get(d) should return true")
	}
}

func TestCacheClear(t *testing.T) {
	c := NewCache(10)
	c.Set("a", 1, time.Minute)
	c.Set("b", 2, time.Minute)

	c.Clear()

	if c.Size() != 0 {
		t.Errorf("Size() after Clear() = %d, want 0", c.Size())
	}
	if _, ok := c.Get("a"); ok {
		t.Error("Get(a) should return false after Clear()")
	}
}

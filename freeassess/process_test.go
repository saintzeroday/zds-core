package freeassess

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/enrichment"
)

// TestEndToEndDoubleOptIn proves the full flow: submit → confirm → worker →
// report. Critically, no report is sent until the confirmation click, and recon
// (Shodan) does not run before it either.
func TestEndToEndDoubleOptIn(t *testing.T) {
	store := newMemStore()
	mailer := &fakeMailer{}

	res := &fakeResolver{
		hosts: map[string][]string{"example.com": {"93.184.216.34"}},
		txt:   map[string][]string{}, // no SPF/DMARC → findings generated
	}
	sho := &fakeShodan{byIP: map[string]*enrichment.ShodanHostResult{
		"93.184.216.34": {IP: "93.184.216.34", Ports: []int{3389}, Vulns: []string{"CVE-2019-0708"}},
	}}
	assessor := New(
		WithResolver(res),
		WithShodan(sho),
		WithCTLookup(func(context.Context, string) ([]string, error) { return nil, nil }),
		WithConfig(Config{PerCheckTimeout: 3 * time.Second, SubdomainPrefixes: []string{"www"}}),
	)

	svc := NewService(store, assessor, mailer, nil, ServiceConfig{
		BaseURL: "https://assess.test",
		Limits:  Limits{PerIPPerHour: 5, PerEmailPerDay: 5, TokenTTL: time.Hour},
	})
	rawToken := "aaaabbbbccccddddaaaabbbbccccdddd"
	svc.newToken = func() string { return rawToken }

	// 1. Submit → confirmation email, no recon.
	sub, err := svc.Submit(context.Background(), "example.com", "owner@example.com", "1.2.3.4", "ua")
	if err != nil {
		t.Fatalf("Submit() error: %v", err)
	}

	// A worker tick now must do nothing — the submission is not confirmed.
	if n, _ := svc.ProcessDue(context.Background(), 10); n != 0 {
		t.Fatalf("ProcessDue before confirm processed %d, want 0", n)
	}
	if sho.calls() != 0 {
		t.Errorf("Shodan called %d times before confirmation, want 0 (credit-burn defense)", sho.calls())
	}
	if mailer.reportSent != 0 {
		t.Errorf("report sent before confirmation (spam-relay defense breached)")
	}

	// 2. Confirm.
	if err := svc.Confirm(context.Background(), rawToken); err != nil {
		t.Fatalf("Confirm() error: %v", err)
	}

	// 3. Worker processes the now-confirmed submission.
	n, err := svc.ProcessDue(context.Background(), 10)
	if err != nil {
		t.Fatalf("ProcessDue() error: %v", err)
	}
	if n != 1 {
		t.Fatalf("ProcessDue processed %d, want 1", n)
	}
	if sho.calls() == 0 {
		t.Error("Shodan not called after confirmation")
	}
	if mailer.reportSent != 1 {
		t.Errorf("reportSent = %d, want 1", mailer.reportSent)
	}

	final, _ := store.GetSubmission(context.Background(), sub.ID)
	if final.State != StateDelivered {
		t.Errorf("final state = %q, want %q", final.State, StateDelivered)
	}
	if final.ResultJSON == "" {
		t.Error("result not persisted")
	}
	if final.UnsubTokenHash == "" {
		t.Error("unsubscribe token not minted at delivery")
	}
}

// TestProcessRetryThenFail verifies retry accounting when the mailer keeps
// failing.
func TestProcessRetryThenFail(t *testing.T) {
	store := newMemStore()

	assessor := New(
		WithResolver(&fakeResolver{hosts: map[string][]string{"example.com": {"93.184.216.34"}}}),
		WithCTLookup(func(context.Context, string) ([]string, error) { return nil, nil }),
		WithConfig(Config{PerCheckTimeout: 2 * time.Second, SubdomainPrefixes: []string{"www"}}),
	)
	svc := NewService(store, assessor, failingMailer{}, nil, ServiceConfig{BaseURL: "https://x.test"})
	rawToken := "1111222233334444111122223333444a"
	svc.newToken = func() string { return rawToken }

	if _, err := svc.Submit(context.Background(), "example.com", "o@example.com", "1.2.3.4", "ua"); err != nil {
		t.Fatalf("Submit(): %v", err)
	}
	if err := svc.Confirm(context.Background(), rawToken); err != nil {
		t.Fatalf("Confirm(): %v", err)
	}

	// Each ProcessDue re-claims the requeued row (state returns to confirmed).
	for i := 0; i < maxAttempts; i++ {
		if _, err := svc.ProcessDue(context.Background(), 10); err != nil {
			t.Fatalf("ProcessDue(): %v", err)
		}
	}
	// After maxAttempts, the row should be failed and no longer claimable.
	got, _ := svc.ProcessDue(context.Background(), 10)
	if got != 0 {
		t.Errorf("still claimable after max attempts: processed %d", got)
	}
}

type failingMailer struct{}

func (failingMailer) SendConfirmation(context.Context, string, string, string, string) error {
	return nil
}
func (failingMailer) SendReport(context.Context, string, string, []byte, []byte, string) error {
	return net.ErrClosed
}

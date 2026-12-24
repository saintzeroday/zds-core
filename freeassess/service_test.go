package freeassess

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// memStore is an in-memory freeassess.Store for tests.
type memStore struct {
	mu         sync.Mutex
	byID       map[string]*Submission
	suppressed map[string]bool
}

func newMemStore() *memStore {
	return &memStore{byID: map[string]*Submission{}, suppressed: map[string]bool{}}
}

func (m *memStore) CreateSubmission(_ context.Context, s *Submission) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *s
	m.byID[s.ID] = &cp
	return nil
}
func (m *memStore) GetSubmission(_ context.Context, id string) (*Submission, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.byID[id]; ok {
		cp := *s
		return &cp, nil
	}
	return nil, nil
}
func (m *memStore) GetByConfirmTokenHash(_ context.Context, hash string) (*Submission, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.byID {
		if s.ConfirmTokenHash != "" && s.ConfirmTokenHash == hash {
			cp := *s
			return &cp, nil
		}
	}
	return nil, nil
}
func (m *memStore) GetByUnsubTokenHash(_ context.Context, hash string) (*Submission, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.byID {
		if s.UnsubTokenHash != "" && s.UnsubTokenHash == hash {
			cp := *s
			return &cp, nil
		}
	}
	return nil, nil
}
func (m *memStore) UpdateSubmission(_ context.Context, s *Submission) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *s
	m.byID[s.ID] = &cp
	return nil
}
func (m *memStore) CountByEmailHashSince(_ context.Context, emailHash string, since time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, s := range m.byID {
		if s.EmailHash == emailHash && !s.SubmittedAt.Before(since) {
			n++
		}
	}
	return n, nil
}
func (m *memStore) CountByIPSince(_ context.Context, ip string, since time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, s := range m.byID {
		if s.RequesterIP == ip && !s.SubmittedAt.Before(since) {
			n++
		}
	}
	return n, nil
}
func (m *memStore) IsSuppressed(_ context.Context, emailHash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.suppressed[emailHash], nil
}
func (m *memStore) SuppressEmail(_ context.Context, emailHash string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.suppressed[emailHash] = true
	return nil
}
func (m *memStore) ClaimQueued(_ context.Context, limit int) ([]*Submission, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Submission
	for _, s := range m.byID {
		if (s.State == StateConfirmed || s.State == StateQueued) && len(out) < limit {
			s.State = StateRunning
			cp := *s
			out = append(out, &cp)
		}
	}
	return out, nil
}

// fakeMailer records what would be sent.
type fakeMailer struct {
	mu          sync.Mutex
	confirmSent int
	reportSent  int
	lastConfirm string
	lastUnsub   string
}

func (f *fakeMailer) SendConfirmation(_ context.Context, _, _, confirmURL, unsubURL string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.confirmSent++
	f.lastConfirm = confirmURL
	f.lastUnsub = unsubURL
	return nil
}
func (f *fakeMailer) SendReport(_ context.Context, _, _ string, _ []byte, _ []byte, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reportSent++
	return nil
}

func newTestService(store Store, mailer Mailer) *Service {
	return NewService(store, New(), mailer, nil, ServiceConfig{
		BaseURL: "https://assess.test",
		Limits:  Limits{PerIPPerHour: 3, PerEmailPerDay: 2, TokenTTL: time.Hour},
	})
}

func TestServiceSubmit_Validation(t *testing.T) {
	tests := []struct {
		name    string
		domain  string
		email   string
		wantErr error
	}{
		{"valid", "example.com", "owner@example.com", nil},
		{"ip literal domain", "203.0.113.9", "owner@example.com", ErrInvalidDomain},
		{"gov domain", "irs.gov", "owner@irs.gov", ErrInvalidDomain},
		{"mil domain", "army.mil", "owner@army.mil", ErrInvalidDomain},
		{"internal literal", "10.0.0.1", "a@b.com", ErrInvalidDomain},
		{"bad email", "example.com", "not-an-email", ErrInvalidEmail},
		{"email with display name", "example.com", "Bob <bob@example.com>", ErrInvalidEmail},
		{"empty domain", "", "a@b.com", ErrInvalidDomain},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(newMemStore(), &fakeMailer{})
			_, err := svc.Submit(context.Background(), tt.domain, tt.email, "1.2.3.4", "ua")
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("Submit() error = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("Submit() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestServiceSubmit_SendsConfirmationNotReport(t *testing.T) {
	store := newMemStore()
	mailer := &fakeMailer{}
	svc := newTestService(store, mailer)

	res, err := svc.Submit(context.Background(), "example.com", "owner@example.com", "1.2.3.4", "ua")
	if err != nil {
		t.Fatalf("Submit() error: %v", err)
	}
	if res.State != StateSubmitted {
		t.Errorf("state = %q, want %q", res.State, StateSubmitted)
	}
	if mailer.confirmSent != 1 {
		t.Errorf("confirmSent = %d, want 1", mailer.confirmSent)
	}
	if mailer.reportSent != 0 {
		t.Errorf("reportSent = %d, want 0 — no report before confirmation", mailer.reportSent)
	}
	// The submission must NOT be queued for recon yet (credit-burn / spam-relay
	// defense: nothing runs before the opt-in click).
	sub, _ := store.GetSubmission(context.Background(), res.ID)
	if sub.State == StateConfirmed || sub.State == StateQueued || sub.State == StateRunning {
		t.Errorf("submission prematurely queued: state=%q", sub.State)
	}
}

func TestServiceSubmit_RateLimits(t *testing.T) {
	t.Run("per-ip", func(t *testing.T) {
		store := newMemStore()
		svc := newTestService(store, &fakeMailer{})
		ip := "9.9.9.9"
		for i := 0; i < 3; i++ {
			if _, err := svc.Submit(context.Background(), "example.com", emailN(i), ip, "ua"); err != nil {
				t.Fatalf("submit %d unexpected error: %v", i, err)
			}
		}
		_, err := svc.Submit(context.Background(), "example.com", "another@x.com", ip, "ua")
		if !errors.Is(err, ErrRateLimited) {
			t.Errorf("4th submit from same IP error = %v, want ErrRateLimited", err)
		}
	})

	t.Run("per-email", func(t *testing.T) {
		store := newMemStore()
		svc := newTestService(store, &fakeMailer{})
		for i := 0; i < 2; i++ {
			if _, err := svc.Submit(context.Background(), "example.com", "same@example.com", ipN(i), "ua"); err != nil {
				t.Fatalf("submit %d error: %v", i, err)
			}
		}
		_, err := svc.Submit(context.Background(), "example.com", "same@example.com", "5.5.5.5", "ua")
		if !errors.Is(err, ErrRateLimited) {
			t.Errorf("3rd submit for same email error = %v, want ErrRateLimited", err)
		}
	})
}

// TestConfirmationHasWorkingOptOut covers red-team finding M1: a victim who
// never asked for the assessment must be able to opt out straight from the
// confirmation email, without ever confirming, and then be suppressed.
func TestConfirmationHasWorkingOptOut(t *testing.T) {
	store := newMemStore()
	mailer := &fakeMailer{}
	svc := newTestService(store, mailer)

	// Deterministic tokens: first newToken() = confirm, second = unsub.
	tokens := []string{"confirmtokenconfirmtokenconfirmtok", "unsubtokenunsubtokenunsubtokenunsu"}
	i := 0
	svc.newToken = func() string { tk := tokens[i%len(tokens)]; i++; return tk }

	if _, err := svc.Submit(context.Background(), "attacker-chosen.com", "victim@target.com", "1.2.3.4", "ua"); err != nil {
		t.Fatalf("Submit() error: %v", err)
	}
	if mailer.lastUnsub == "" {
		t.Fatal("confirmation email carried no unsubscribe URL")
	}
	// Victim clicks the opt-out WITHOUT ever confirming.
	if err := svc.Unsubscribe(context.Background(), "unsubtokenunsubtokenunsubtokenunsu"); err != nil {
		t.Fatalf("Unsubscribe() from confirmation link error: %v", err)
	}
	// The victim's address is now suppressed — a re-submit is refused.
	if _, err := svc.Submit(context.Background(), "attacker-chosen.com", "victim@target.com", "5.5.5.5", "ua"); err != ErrSuppressed {
		t.Errorf("re-submit after opt-out error = %v, want ErrSuppressed", err)
	}
}

func TestServiceSubmit_Suppressed(t *testing.T) {
	store := newMemStore()
	store.suppressed[hashString("gone@example.com")] = true
	svc := newTestService(store, &fakeMailer{})
	_, err := svc.Submit(context.Background(), "example.com", "gone@example.com", "1.2.3.4", "ua")
	if !errors.Is(err, ErrSuppressed) {
		t.Errorf("Submit() for suppressed email error = %v, want ErrSuppressed", err)
	}
}

func TestServiceConfirmFlow(t *testing.T) {
	store := newMemStore()
	mailer := &fakeMailer{}
	svc := newTestService(store, mailer)

	// Capture the raw token by injecting a deterministic token generator.
	rawToken := "deadbeefdeadbeefdeadbeefdeadbeef"
	svc.newToken = func() string { return rawToken }

	res, err := svc.Submit(context.Background(), "example.com", "owner@example.com", "1.2.3.4", "ua")
	if err != nil {
		t.Fatalf("Submit() error: %v", err)
	}

	// Wrong token rejected.
	if err := svc.Confirm(context.Background(), "wrongtoken"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Confirm(wrong) error = %v, want ErrNotFound", err)
	}

	// Correct token confirms and queues.
	if err := svc.Confirm(context.Background(), rawToken); err != nil {
		t.Fatalf("Confirm() error: %v", err)
	}
	sub, _ := store.GetSubmission(context.Background(), res.ID)
	if sub.State != StateConfirmed || sub.ConsentState != ConsentConfirmed {
		t.Errorf("after confirm: state=%q consent=%q", sub.State, sub.ConsentState)
	}

	// A double-click on the confirmation link is idempotent — clean no-op success,
	// not an error the user would see as "link invalid".
	if err := svc.Confirm(context.Background(), rawToken); err != nil {
		t.Errorf("replay Confirm() error = %v, want nil (idempotent)", err)
	}
	// And it must NOT re-transition or re-enqueue: still exactly confirmed once.
	sub2, _ := store.GetSubmission(context.Background(), res.ID)
	if sub2.State != StateConfirmed {
		t.Errorf("state after replay = %q, want %q (no re-transition)", sub2.State, StateConfirmed)
	}
}

func TestServiceConfirm_Expired(t *testing.T) {
	store := newMemStore()
	svc := newTestService(store, &fakeMailer{})
	rawToken := "cafebabecafebabecafebabecafebabe"
	svc.newToken = func() string { return rawToken }

	// Freeze "now" in the past so the token is already expired at confirm time.
	base := time.Now()
	svc.now = func() time.Time { return base }
	if _, err := svc.Submit(context.Background(), "example.com", "owner@example.com", "1.2.3.4", "ua"); err != nil {
		t.Fatalf("Submit() error: %v", err)
	}
	// Advance past the TTL.
	svc.now = func() time.Time { return base.Add(2 * time.Hour) }
	if err := svc.Confirm(context.Background(), rawToken); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("Confirm() after TTL error = %v, want ErrTokenExpired", err)
	}
}

func emailN(i int) string { return "u" + string(rune('a'+i)) + "@example.com" }
func ipN(i int) string    { return "8.8.8." + string(rune('0'+i)) }

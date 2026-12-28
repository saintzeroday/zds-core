package freeassess

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
)

// Submission lifecycle states.
const (
	StateSubmitted    = "submitted"    // confirmation email sent, awaiting click
	StateConfirmed    = "confirmed"    // opt-in clicked; ready to enqueue
	StateQueued       = "queued"       // waiting for a worker
	StateRunning      = "running"      // assessment in progress
	StateReportReady  = "report_ready" // report rendered, sending
	StateDelivered    = "delivered"    // report emailed
	StateFailed       = "failed"       // gave up after retries
	StateRejected     = "rejected"     // screened out at submit time
	StateUnsubscribed = "unsubscribed"
)

// Consent states for the double opt-in audit trail.
const (
	ConsentPending      = "pending"
	ConsentConfirmed    = "confirmed"
	ConsentUnsubscribed = "unsubscribed"
)

// Submission is the persisted record for one free-assessment request. Tokens
// are stored hashed; the raw token exists only in the email link.
type Submission struct {
	ID               string
	Domain           string
	Email            string
	EmailHash        string // sha256 of lowercased email, for rate limiting/suppression
	RequesterIP      string
	UserAgent        string
	State            string
	ConsentState     string
	ConfirmTokenHash string
	UnsubTokenHash   string
	TokenExpiresAt   time.Time
	SubmittedAt      time.Time
	ConfirmedAt      time.Time
	AssessedAt       time.Time
	DeliveredAt      time.Time
	AttemptCount     int
	LastError        string
	ResultJSON       string // rendered/structured result, purged on retention sweep
}

// Store persists submissions. Implemented by package store (SQLite); an
// in-memory version backs the tests.
type Store interface {
	CreateSubmission(ctx context.Context, s *Submission) error
	GetSubmission(ctx context.Context, id string) (*Submission, error)
	GetByConfirmTokenHash(ctx context.Context, hash string) (*Submission, error)
	GetByUnsubTokenHash(ctx context.Context, hash string) (*Submission, error)
	UpdateSubmission(ctx context.Context, s *Submission) error
	CountByEmailHashSince(ctx context.Context, emailHash string, since time.Time) (int, error)
	CountByIPSince(ctx context.Context, ip string, since time.Time) (int, error)
	IsSuppressed(ctx context.Context, emailHash string) (bool, error)
	ClaimQueued(ctx context.Context, limit int) ([]*Submission, error)
}

// Mailer sends the two transactional emails. The confirmation email carries its
// own unsubscribe link so a recipient who did not request the assessment can
// suppress all further contact with one click (anti-relay control).
type Mailer interface {
	SendConfirmation(ctx context.Context, to, domain, confirmURL, unsubscribeURL string) error
	SendReport(ctx context.Context, to, domain string, htmlBody []byte, pdf []byte, unsubscribeURL string) error
}

// Logger is the minimal logging surface (satisfied by *slog.Logger via a small
// adapter, or any structured logger). Kept tiny to avoid a hard dependency.
type Logger interface {
	Printf(format string, args ...any)
}

// Limits controls abuse throttling.
type Limits struct {
	PerIPPerHour   int           // max submissions from one IP per hour (default 5)
	PerEmailPerDay int           // max submissions per email per day (default 3)
	TokenTTL       time.Duration // confirmation link validity (default 24h)
}

// ServiceConfig configures the Service.
type ServiceConfig struct {
	BaseURL string // e.g. https://assess.example.com — used to build links
	Limits  Limits
}

// Service is the submission state machine: validate → confirm → assess →
// deliver. It is transport-agnostic; the HTTP handlers are thin wrappers.
type Service struct {
	store    Store
	assessor *Assessor
	mailer   Mailer
	log      Logger
	cfg      ServiceConfig
	now      func() time.Time
	newID    func() string
	newToken func() string
}

// Errors returned by Submit, distinguishable for the right HTTP status.
var (
	ErrInvalidDomain = errors.New("invalid domain")
	ErrInvalidEmail  = errors.New("invalid email")
	ErrRateLimited   = errors.New("rate limited")
	ErrSuppressed    = errors.New("email unsubscribed")
	ErrNotFound      = errors.New("not found")
	ErrTokenExpired  = errors.New("token expired")
)

// NewService builds a Service. store, assessor, and mailer are required.
func NewService(store Store, assessor *Assessor, mailer Mailer, log Logger, cfg ServiceConfig) *Service {
	if cfg.Limits.PerIPPerHour <= 0 {
		cfg.Limits.PerIPPerHour = 5
	}
	if cfg.Limits.PerEmailPerDay <= 0 {
		// Deliberately low: a legitimate owner rarely needs more than a couple of
		// snapshots to one address per day, and a low cap limits how often any one
		// victim address can be emailed if abused.
		cfg.Limits.PerEmailPerDay = 2
	}
	if cfg.Limits.TokenTTL <= 0 {
		cfg.Limits.TokenTTL = 24 * time.Hour
	}
	return &Service{
		store:    store,
		assessor: assessor,
		mailer:   mailer,
		log:      log,
		cfg:      cfg,
		now:      time.Now,
		newID:    randID,
		newToken: randToken,
	}
}

// SubmitResult is returned to the caller after a successful submission.
type SubmitResult struct {
	ID    string
	State string
}

// Submit validates and screens a request, persists it, and (via Phase 7) sends
// the confirmation email. Crucially, NO reconnaissance runs here — recon only
// happens after the opt-in click, so we never spend Shodan credits or contact a
// domain on behalf of an unconfirmed submitter.
func (svc *Service) Submit(ctx context.Context, rawDomain, rawEmail, requesterIP, userAgent string) (*SubmitResult, error) {
	domain, err := ValidateDomain(rawDomain)
	if err != nil {
		svc.logf("free-assessment rejected: ip=%s reason=%q domain=%q", requesterIP, err.Error(), rawDomain)
		return nil, fmt.Errorf("%w: %s", ErrInvalidDomain, err.Error())
	}
	email, err := validateEmail(rawEmail)
	if err != nil {
		svc.logf("free-assessment rejected: ip=%s reason=%q", requesterIP, "invalid email")
		return nil, ErrInvalidEmail
	}
	emailHash := hashString(email)

	// Suppression: an unsubscribed address never gets mailed again (fail closed on DB errors).
	suppressed, err := svc.store.IsSuppressed(ctx, emailHash)
	if err != nil {
		svc.logf("free-assessment suppression lookup error: %v", err)
		return nil, fmt.Errorf("checking suppression: %w", err)
	}
	if suppressed {
		return nil, ErrSuppressed
	}

	// Rate limits (defense in depth alongside the HTTP-layer per-IP limiter; fail closed on DB errors).
	now := svc.now()
	ipCount, err := svc.store.CountByIPSince(ctx, requesterIP, now.Add(-time.Hour))
	if err != nil {
		svc.logf("free-assessment ip rate-limit lookup error: %v", err)
		return nil, fmt.Errorf("checking ip rate limit: %w", err)
	}
	if ipCount >= svc.cfg.Limits.PerIPPerHour {
		svc.logf("free-assessment rejected: ip=%s reason=ip_rate_limit count=%d", requesterIP, ipCount)
		return nil, ErrRateLimited
	}
	emailCount, err := svc.store.CountByEmailHashSince(ctx, emailHash, now.Add(-24*time.Hour))
	if err != nil {
		svc.logf("free-assessment email rate-limit lookup error: %v", err)
		return nil, fmt.Errorf("checking email rate limit: %w", err)
	}
	if emailCount >= svc.cfg.Limits.PerEmailPerDay {
		svc.logf("free-assessment rejected: ip=%s reason=email_rate_limit", requesterIP)
		return nil, ErrRateLimited
	}

	rawToken := svc.newToken()
	// Mint an unsubscribe token now so the confirmation email itself carries a
	// working opt-out. A victim who never asked for this can suppress all further
	// contact without ever confirming (anti-relay control). The raw value goes
	// only into the email; we store its hash.
	rawUnsub := svc.newToken()
	sub := &Submission{
		ID:               svc.newID(),
		Domain:           domain,
		Email:            email,
		EmailHash:        emailHash,
		RequesterIP:      requesterIP,
		UserAgent:        truncateStr(userAgent, 512),
		State:            StateSubmitted,
		ConsentState:     ConsentPending,
		ConfirmTokenHash: hashString(rawToken),
		UnsubTokenHash:   hashString(rawUnsub),
		TokenExpiresAt:   now.Add(svc.cfg.Limits.TokenTTL),
		SubmittedAt:      now,
	}
	if err := svc.store.CreateSubmission(ctx, sub); err != nil {
		return nil, err
	}
	svc.logf("free-assessment submitted: id=%s ip=%s domain=%s", sub.ID, requesterIP, domain)

	// Send confirmation (double opt-in). A mail failure is non-fatal to the
	// request; the record stands and can be retried.
	confirmURL := svc.cfg.BaseURL + "/free-assessment/confirm?token=" + rawToken
	unsubURL := svc.cfg.BaseURL + "/free-assessment/unsubscribe?token=" + rawUnsub
	if svc.mailer != nil {
		if err := svc.mailer.SendConfirmation(ctx, email, domain, confirmURL, unsubURL); err != nil {
			svc.logf("free-assessment confirmation email failed: id=%s err=%v", sub.ID, err)
		}
	}

	return &SubmitResult{ID: sub.ID, State: sub.State}, nil
}

// Confirm processes the double opt-in click: it validates the confirmation
// token, records consent, and moves the submission into the queue for the
// worker to assess. Only after this point does any reconnaissance run.
//
// Confirmation is effectively single-use via the state guard (only a submission
// still in StateSubmitted transitions), and idempotent: re-clicking a confirmed
// link is a clean no-op success rather than an error. The confirm token is left
// in place so the idempotent replay can still find the row; it is inert once
// confirmed because the state guard blocks any second transition.
func (svc *Service) Confirm(ctx context.Context, rawToken string) error {
	sub, err := svc.store.GetByConfirmTokenHash(ctx, hashString(rawToken))
	if err != nil {
		return err
	}
	if sub == nil {
		return ErrNotFound
	}
	// Idempotent success first, so a double-click (even after expiry) is friendly.
	if sub.ConsentState == ConsentConfirmed {
		return nil
	}
	now := svc.now()
	if !sub.TokenExpiresAt.IsZero() && now.After(sub.TokenExpiresAt) {
		return ErrTokenExpired
	}
	if sub.State != StateSubmitted {
		return ErrNotFound
	}

	sub.ConsentState = ConsentConfirmed
	sub.State = StateConfirmed
	sub.ConfirmedAt = now
	// The unsubscribe token is minted at report-send time (worker), so its raw
	// value can be embedded in the report email without ever being stored.
	if err := svc.store.UpdateSubmission(ctx, sub); err != nil {
		return err
	}
	svc.logf("free-assessment confirmed: id=%s domain=%s", sub.ID, sub.Domain)
	return nil
}

// Unsubscribe suppresses future contact for the email tied to an unsubscribe
// token, and marks the submission unsubscribed.
func (svc *Service) Unsubscribe(ctx context.Context, rawToken string) error {
	sub, err := svc.store.GetByUnsubTokenHash(ctx, hashString(rawToken))
	if err != nil {
		return err
	}
	if sub == nil {
		return ErrNotFound
	}
	sub.ConsentState = ConsentUnsubscribed
	sub.State = StateUnsubscribed
	if err := svc.store.UpdateSubmission(ctx, sub); err != nil {
		return err
	}
	if s, ok := svc.store.(interface {
		SuppressEmail(context.Context, string, time.Time) error
	}); ok {
		_ = s.SuppressEmail(ctx, sub.EmailHash, svc.now())
	}
	svc.logf("free-assessment unsubscribed: id=%s", sub.ID)
	return nil
}

// Status returns the current state of a submission by ID.
func (svc *Service) Status(ctx context.Context, id string) (string, error) {
	sub, err := svc.store.GetSubmission(ctx, id)
	if err != nil {
		return "", err
	}
	if sub == nil {
		return "", ErrNotFound
	}
	return sub.State, nil
}

// ---- helpers ----

func (svc *Service) logf(format string, args ...any) {
	if svc.log != nil {
		svc.log.Printf(format, args...)
	}
}

func validateEmail(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) == 0 || len(s) > 254 {
		return "", errors.New("bad length")
	}
	addr, err := mail.ParseAddress(s)
	if err != nil {
		return "", err
	}
	// mail.ParseAddress accepts display names; require the bare address form.
	if addr.Address != s {
		return "", errors.New("address must be bare, no display name")
	}
	at := strings.LastIndexByte(addr.Address, '@')
	if at < 1 || at == len(addr.Address)-1 {
		return "", errors.New("missing domain")
	}
	if !strings.Contains(addr.Address[at+1:], ".") {
		return "", errors.New("domain has no dot")
	}
	return strings.ToLower(addr.Address), nil
}

func hashString(s string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(s)))
	return hex.EncodeToString(sum[:])
}

func randID() string { return randHex(16) }

func randToken() string { return randHex(32) }

// randHex returns n cryptographically-random bytes hex-encoded. It panics if the
// system RNG fails: proceeding with a predictable/zero token would let an
// attacker forge confirmation or unsubscribe links, so refusing to continue is
// the safe choice.
func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("freeassess: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

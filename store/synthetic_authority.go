package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/saintzeroday/zds-core/pkg/execution"
)

// This library models authority and integer simulation units only. It never
// dispatches a task or implements payments. The host owns fixture construction;
// do not expose this constructor or the privileged handles to worker/model input.
const migrationV38 = `
CREATE TABLE synthetic_budgets (
 tenant_id INTEGER NOT NULL REFERENCES tenants(id),
 budget_id TEXT NOT NULL,
 issuer TEXT NOT NULL,
 limit_units INTEGER NOT NULL CHECK(typeof(limit_units)='integer' AND limit_units>=0),
 committed INTEGER NOT NULL DEFAULT 0 CHECK(typeof(committed)='integer' AND committed>=0),
 outstanding INTEGER NOT NULL DEFAULT 0 CHECK(typeof(outstanding)='integer' AND outstanding>=0),
 PRIMARY KEY(tenant_id,budget_id),
 CHECK(committed<=limit_units AND outstanding<=limit_units-committed)
);
CREATE TABLE synthetic_grants (
 tenant_id INTEGER NOT NULL,
 grant_id TEXT NOT NULL,
 grant_json TEXT NOT NULL,
 revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
 PRIMARY KEY(tenant_id,grant_id)
);
CREATE TABLE synthetic_approvals (
 tenant_id INTEGER NOT NULL,
 approval_id TEXT NOT NULL,
 request_digest TEXT NOT NULL,
 reviewer TEXT NOT NULL,
 expires_at TEXT NOT NULL,
 consumed_key TEXT,
 PRIMARY KEY(tenant_id,approval_id)
);
CREATE TABLE synthetic_reservations (
 tenant_id INTEGER NOT NULL,
 subject TEXT NOT NULL,
 request_key TEXT NOT NULL,
 request_digest TEXT NOT NULL,
 grant_id TEXT NOT NULL,
 budget_id TEXT NOT NULL,
 maximum INTEGER NOT NULL CHECK(typeof(maximum)='integer' AND maximum>0),
 spent INTEGER NOT NULL DEFAULT 0 CHECK(typeof(spent)='integer' AND spent>=0 AND spent<=maximum),
 state TEXT NOT NULL CHECK(state IN ('reserved','settled','released')),
 PRIMARY KEY(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,grant_id) REFERENCES synthetic_grants(tenant_id,grant_id),
 FOREIGN KEY(tenant_id,budget_id) REFERENCES synthetic_budgets(tenant_id,budget_id)
);
CREATE TABLE synthetic_results (
 tenant_id INTEGER NOT NULL,
 actor TEXT NOT NULL,
 operation TEXT NOT NULL,
 request_key TEXT NOT NULL,
 request_digest TEXT NOT NULL,
 result_json TEXT NOT NULL,
 audit_id INTEGER NOT NULL REFERENCES audit_events(id),
 PRIMARY KEY(tenant_id,actor,operation,request_key)
);
CREATE TRIGGER synthetic_results_no_update BEFORE UPDATE ON synthetic_results
 BEGIN SELECT RAISE(ABORT,'synthetic results are append only'); END;
CREATE TRIGGER synthetic_results_no_delete BEFORE DELETE ON synthetic_results
 BEGIN SELECT RAISE(ABORT,'synthetic results are append only'); END;
CREATE TRIGGER synthetic_audit_no_update BEFORE UPDATE ON audit_events
 WHEN OLD.resource='synthetic_authority' OR NEW.resource='synthetic_authority'
 BEGIN SELECT RAISE(ABORT,'synthetic audit is append only'); END;
CREATE TRIGGER synthetic_audit_no_delete BEFORE DELETE ON audit_events
 WHEN OLD.resource='synthetic_authority'
 BEGIN SELECT RAISE(ABORT,'synthetic audit is append only'); END;
`

// SyntheticFixture is trusted host configuration, not an authentication protocol.
// Each identity stands in for a verified principal at an existing trusted caller
// boundary. Give an agent ONLY its SyntheticAgent handle. None of these handles
// has a serializable identity or a caller-controlled role field.
// Now must be a trusted, concurrency-safe clock; nil uses time.Now.
type SyntheticFixture struct {
	TenantID                               int64
	Principal, Subject, Reviewer, BudgetID string
	LimitUnits, MaxReservationUnits        int64
	NotBefore, ExpiresAt                   time.Time
	Policy                                 execution.Policy
	Action                                 execution.ActionRequest
	Now                                    func() time.Time
}

type syntheticAuthority struct {
	db           *DB
	fixture      SyntheticFixture
	guardian     *execution.Guardian
	actionDigest string
}
type SyntheticPrincipal struct{ authority *syntheticAuthority }
type SyntheticReviewer struct{ authority *syntheticAuthority }
type SyntheticAgent struct{ authority *syntheticAuthority }

// SyntheticGrant is immutable after issuance. A new version requires a new ID;
// revoked IDs cannot be recycled. Digests are computed by Issue, never accepted
// from model/source text. The exact TaskSpec also binds candidate/base/inputs.
type SyntheticGrant struct {
	ID                                     string
	Version                                int64
	TenantID                               int64
	Issuer, Subject, BudgetID              string
	MaxUnits                               int64
	NotBefore, ExpiresAt                   time.Time
	RequireApproval                        bool
	TaskDigest, ActionDigest, PolicyDigest string
}

type SyntheticRequest struct {
	Key, GrantID string
	GrantVersion int64
	ApprovalID   string
	MaxUnits     int64
	Task         execution.TaskSpec
	Action       execution.ActionRequest
}

// SyntheticResult is a durable historical decision, NOT a dispatch capability.
// An Allow with State=reserved is not permission to run an external action.
// Only Settle performs the simulated effect, in the same transaction as evidence.
// Storage/commit errors return a zero result: the outcome is unknown; retry the
// exact operation or inspect the balance. Never assume an error frees units.
type SyntheticResult struct {
	Outcome                      execution.Outcome
	Reason, RequestDigest, State string
	Units, AuditID               int64
}

type SyntheticBalance struct{ Limit, Committed, Outstanding int64 }

var syntheticID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

func syntheticHash(v any) string {
	b, _ := json.Marshal(v) // all call sites use concrete, JSON-safe value types
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// encoding/json replaces invalid UTF-8 in strings with U+FFFD. Reject that
// lossy conversion before hashing so distinct command/target bytes cannot share
// a grant, approval or retry digest. These are concrete internal payload types;
// binary input slices retain their lossless base64 encoding. Only exported
// fields participate (time.Time's private representation is not JSON text).
func syntheticExactText(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.String:
		return utf8.ValidString(v.String())
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() && !syntheticExactText(v.Field(i)) {
				return false
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return true
		}
		for i := 0; i < v.Len(); i++ {
			if !syntheticExactText(v.Index(i)) {
				return false
			}
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			if !syntheticExactText(iter.Key()) || !syntheticExactText(iter.Value()) {
				return false
			}
		}
	}
	return true
}

func (db *DB) NewSyntheticAuthority(f SyntheticFixture) (*SyntheticPrincipal, *SyntheticReviewer, *SyntheticAgent, error) {
	fail := func() (*SyntheticPrincipal, *SyntheticReviewer, *SyntheticAgent, error) {
		return nil, nil, nil, fmt.Errorf("invalid trusted synthetic fixture")
	}
	if db == nil || db.conn == nil || f.TenantID < 1 || f.TenantID != f.Policy.TenantID ||
		!syntheticExactText(reflect.ValueOf(f.Policy)) || !syntheticExactText(reflect.ValueOf(f.Action)) ||
		!syntheticID.MatchString(f.Principal) || !syntheticID.MatchString(f.Subject) || !syntheticID.MatchString(f.Reviewer) ||
		!syntheticID.MatchString(f.BudgetID) || f.Principal == f.Subject || f.Reviewer == f.Subject ||
		f.LimitUnits < 1 || f.MaxReservationUnits < 1 || f.MaxReservationUnits > f.LimitUnits ||
		f.NotBefore.IsZero() || !f.ExpiresAt.After(f.NotBefore) {
		return fail()
	}
	g, err := execution.NewGuardian(f.Policy)
	if err != nil {
		return fail()
	}
	d := g.Decide(f.Action)
	if d.Outcome == execution.Deny {
		return fail()
	}
	var exists int
	if err = db.conn.QueryRow(`SELECT 1 FROM tenants WHERE id=?`, f.TenantID).Scan(&exists); err != nil {
		return fail()
	}
	// Guardian copies the policy and we retain only the digest of the host action.
	// Drop all caller-owned slices/maps rather than retaining mutable authority.
	f.Policy = execution.Policy{}
	f.Action = execution.ActionRequest{}
	if f.Now == nil {
		f.Now = time.Now
	}
	a := &syntheticAuthority{db: db, fixture: f, guardian: g, actionDigest: d.RequestDigest}
	return &SyntheticPrincipal{a}, &SyntheticReviewer{a}, &SyntheticAgent{a}, nil
}

func syntheticDenied(reason string) SyntheticResult {
	return SyntheticResult{Outcome: execution.Deny, Reason: reason}
}
func syntheticAllowed(state string, units int64) SyntheticResult {
	return SyntheticResult{Outcome: execution.Allow, Reason: "synthetic decision recorded", State: state, Units: units}
}

// transact obtains the SQLite writer lock BEFORE reading any authority, budget,
// approval or idempotency state. This works across independent DB handles/processes
// and avoids deferred read->write snapshot upgrades. Revocation uses this same
// path. No process mutex, cached balance or caller clock arbitrates authority.
func (a *syntheticAuthority) transact(ctx context.Context, actor, op, key string, payload any, apply func(*sql.Tx, time.Time) (SyntheticResult, error)) (SyntheticResult, error) {
	if a == nil || a.db == nil {
		return SyntheticResult{}, fmt.Errorf("synthetic authority unavailable")
	}
	encodedPayload, err := json.Marshal(payload)
	if err != nil || !syntheticExactText(reflect.ValueOf(payload)) {
		return SyntheticResult{}, fmt.Errorf("invalid synthetic payload")
	}
	sum := sha256.Sum256(encodedPayload)
	requestDigest := hex.EncodeToString(sum[:])
	tx, err := a.db.conn.BeginTx(ctx, nil)
	if err != nil {
		return SyntheticResult{}, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE synthetic_budgets SET limit_units=limit_units WHERE tenant_id=? AND budget_id=?`, a.fixture.TenantID, a.fixture.BudgetID); err != nil {
		return SyntheticResult{}, err
	}
	validKey := syntheticID.MatchString(key)
	mismatch := false
	if validKey {
		var oldDigest, encoded string
		err = tx.QueryRowContext(ctx, `SELECT request_digest,result_json FROM synthetic_results WHERE tenant_id=? AND actor=? AND operation=? AND request_key=?`, a.fixture.TenantID, actor, op, key).Scan(&oldDigest, &encoded)
		if err == nil {
			if oldDigest == requestDigest {
				var result SyntheticResult
				if err = json.Unmarshal([]byte(encoded), &result); err != nil {
					return SyntheticResult{}, err
				}
				if err = tx.Commit(); err != nil {
					return SyntheticResult{}, err
				}
				return result, nil
			}
			mismatch = true
		} else if !errors.Is(err, sql.ErrNoRows) {
			return SyntheticResult{}, err
		}
	}
	now := a.fixture.Now().UTC()
	result := syntheticDenied("invalid idempotency key")
	if mismatch {
		result = syntheticDenied("idempotency payload mismatch")
	} else if validKey {
		result, err = apply(tx, now)
	}
	if err != nil {
		return SyntheticResult{}, err
	}
	result.RequestDigest = requestDigest
	metadata, _ := json.Marshal(result)
	eventAction := "simulation." + op
	if strings.HasPrefix(op, "local-") {
		eventAction = "execution." + op
	}
	event, err := tx.ExecContext(ctx, `INSERT INTO audit_events(tenant_id,action,user_id,username,ip_address,resource,resource_id,detail,success,metadata) VALUES(?,?,?,'','','synthetic_authority',?,?,?,?)`, a.fixture.TenantID, eventAction, actor, syntheticHash(key), result.Reason, result.Outcome == execution.Allow, string(metadata))
	if err != nil {
		return SyntheticResult{}, err
	}
	if result.AuditID, err = event.LastInsertId(); err != nil {
		return SyntheticResult{}, err
	}
	if validKey && !mismatch {
		encoded, _ := json.Marshal(result)
		_, err = tx.ExecContext(ctx, `INSERT INTO synthetic_results(tenant_id,actor,operation,request_key,request_digest,result_json,audit_id) VALUES(?,?,?,?,?,?,?)`, a.fixture.TenantID, actor, op, key, requestDigest, string(encoded), result.AuditID)
		if err != nil {
			return SyntheticResult{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return SyntheticResult{}, err
	}
	return result, nil
}

func (p *SyntheticPrincipal) CreateBudget(ctx context.Context) (SyntheticResult, error) {
	if p == nil || p.authority == nil {
		return SyntheticResult{}, fmt.Errorf("synthetic authority unavailable")
	}
	a := p.authority
	f := a.fixture
	payload := struct {
		Issuer, Budget string
		Limit          int64
	}{f.Principal, f.BudgetID, f.LimitUnits}
	return a.transact(ctx, f.Principal, "budget", f.BudgetID, payload, func(tx *sql.Tx, _ time.Time) (SyntheticResult, error) {
		var issuer string
		var limit int64
		err := tx.QueryRowContext(ctx, `SELECT issuer,limit_units FROM synthetic_budgets WHERE tenant_id=? AND budget_id=?`, f.TenantID, f.BudgetID).Scan(&issuer, &limit)
		if err == nil {
			if issuer != f.Principal || limit != f.LimitUnits {
				return syntheticDenied("budget scope mismatch"), nil
			}
			return syntheticAllowed("budget", limit), nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return SyntheticResult{}, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO synthetic_budgets(tenant_id,budget_id,issuer,limit_units) VALUES(?,?,?,?)`, f.TenantID, f.BudgetID, f.Principal, f.LimitUnits)
		return syntheticAllowed("budget", f.LimitUnits), err
	})
}

func (a *syntheticAuthority) scope(task execution.TaskSpec, action execution.ActionRequest) (execution.Decision, execution.Decision, bool) {
	td, ad := a.guardian.Admit(task), a.guardian.Decide(action)
	return td, ad, td.Outcome == execution.Allow && ad.Outcome != execution.Deny && ad.RequestDigest == a.actionDigest && task.WorkerID == a.fixture.Subject
}

func (p *SyntheticPrincipal) Issue(ctx context.Context, g SyntheticGrant, task execution.TaskSpec, action execution.ActionRequest) (SyntheticResult, error) {
	if p == nil || p.authority == nil {
		return SyntheticResult{}, fmt.Errorf("synthetic authority unavailable")
	}
	a := p.authority
	f := a.fixture
	payload := struct {
		Grant  SyntheticGrant
		Task   execution.TaskSpec
		Action execution.ActionRequest
	}{g, task, action}
	return a.transact(ctx, f.Principal, "issue", g.ID, payload, func(tx *sql.Tx, now time.Time) (SyntheticResult, error) {
		td, ad, ok := a.scope(task, action)
		if !ok || g.Version < 1 || g.TenantID != f.TenantID || g.Issuer != f.Principal || g.Subject != f.Subject || g.BudgetID != f.BudgetID ||
			g.MaxUnits < 1 || g.MaxUnits > f.MaxReservationUnits || g.NotBefore.Before(f.NotBefore) || !g.ExpiresAt.After(g.NotBefore) || g.ExpiresAt.After(f.ExpiresAt) || !now.Before(g.ExpiresAt) ||
			g.TaskDigest != "" || g.ActionDigest != "" || g.PolicyDigest != "" {
			return syntheticDenied("grant outside trusted scope"), nil
		}
		var issuer string
		var limit int64
		err := tx.QueryRowContext(ctx, `SELECT issuer,limit_units FROM synthetic_budgets WHERE tenant_id=? AND budget_id=?`, f.TenantID, f.BudgetID).Scan(&issuer, &limit)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (issuer != f.Principal || limit != f.LimitUnits) {
			return syntheticDenied("budget unavailable"), nil
		}
		if err != nil {
			return SyntheticResult{}, err
		}
		var exists int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM synthetic_grants WHERE tenant_id=? AND grant_id=?`, f.TenantID, g.ID).Scan(&exists)
		if err == nil {
			return syntheticDenied("grant id already issued"), nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return SyntheticResult{}, err
		}
		g.TaskDigest, g.ActionDigest, g.PolicyDigest = td.RequestDigest, ad.RequestDigest, a.guardian.PolicyDigest()
		b, _ := json.Marshal(g)
		_, err = tx.ExecContext(ctx, `INSERT INTO synthetic_grants(tenant_id,grant_id,grant_json) VALUES(?,?,?)`, f.TenantID, g.ID, string(b))
		return syntheticAllowed("issued", g.MaxUnits), err
	})
}

func (a *syntheticAuthority) authorize(ctx context.Context, tx *sql.Tx, r SyntheticRequest, now time.Time) (SyntheticGrant, execution.Outcome, error) {
	var g SyntheticGrant
	var encoded string
	var revoked bool
	err := tx.QueryRowContext(ctx, `SELECT grant_json,revoked FROM synthetic_grants WHERE tenant_id=? AND grant_id=?`, a.fixture.TenantID, r.GrantID).Scan(&encoded, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return g, execution.Deny, nil
	}
	if err != nil {
		return g, execution.Deny, err
	}
	if err = json.Unmarshal([]byte(encoded), &g); err != nil {
		return g, execution.Deny, err
	}
	td, ad, ok := a.scope(r.Task, r.Action)
	f := a.fixture
	if !ok || revoked || g.TenantID != f.TenantID || g.Issuer != f.Principal || g.Subject != f.Subject || g.BudgetID != f.BudgetID || g.ID != r.GrantID || g.Version != r.GrantVersion ||
		g.TaskDigest != td.RequestDigest || g.ActionDigest != ad.RequestDigest || g.PolicyDigest != a.guardian.PolicyDigest() ||
		now.Before(g.NotBefore) || !now.Before(g.ExpiresAt) || now.Before(f.NotBefore) || !now.Before(f.ExpiresAt) ||
		r.MaxUnits < 1 || r.MaxUnits > g.MaxUnits || r.MaxUnits > f.MaxReservationUnits || !syntheticID.MatchString(r.Key) ||
		r.ApprovalID != "" && !syntheticID.MatchString(r.ApprovalID) {
		return g, execution.Deny, nil
	}
	if g.RequireApproval || ad.Outcome == execution.RequireHuman {
		return g, execution.RequireHuman, nil
	}
	return g, execution.Allow, nil
}

// Approve binds the reviewer and one approval ID to the entire exact request,
// including its idempotency key, grant version, target, candidate and maximum.
// Agent/model text cannot reach this handle or set reviewer identity.
func (p *SyntheticReviewer) Approve(ctx context.Context, r SyntheticRequest, expires time.Time) (SyntheticResult, error) {
	if p == nil || p.authority == nil {
		return SyntheticResult{}, fmt.Errorf("synthetic authority unavailable")
	}
	a := p.authority
	payload := struct {
		Request SyntheticRequest
		Expires time.Time
	}{r, expires}
	return a.transact(ctx, a.fixture.Reviewer, "approve", r.ApprovalID, payload, func(tx *sql.Tx, now time.Time) (SyntheticResult, error) {
		g, out, err := a.authorize(ctx, tx, r, now)
		if err != nil {
			return SyntheticResult{}, err
		}
		if out == execution.Deny || !expires.After(now) || expires.After(g.ExpiresAt) || expires.After(a.fixture.ExpiresAt) {
			return syntheticDenied("approval outside trusted scope"), nil
		}
		var exists int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM synthetic_approvals WHERE tenant_id=? AND approval_id=?`, a.fixture.TenantID, r.ApprovalID).Scan(&exists)
		if err == nil {
			return syntheticDenied("approval id already issued"), nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return SyntheticResult{}, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO synthetic_approvals(tenant_id,approval_id,request_digest,reviewer,expires_at) VALUES(?,?,?,?,?)`, a.fixture.TenantID, r.ApprovalID, syntheticHash(r), a.fixture.Reviewer, expires.UTC().Format(time.RFC3339Nano))
		return syntheticAllowed("approved", r.MaxUnits), err
	})
}

func (a *syntheticAuthority) approval(ctx context.Context, tx *sql.Tx, r SyntheticRequest, now time.Time, consuming bool) (bool, error) {
	var digest, reviewer, expiry string
	var key sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT request_digest,reviewer,expires_at,consumed_key FROM synthetic_approvals WHERE tenant_id=? AND approval_id=?`, a.fixture.TenantID, r.ApprovalID).Scan(&digest, &reviewer, &expiry, &key)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	end, err := time.Parse(time.RFC3339Nano, expiry)
	if err != nil {
		return false, err
	}
	return digest == syntheticHash(r) && reviewer == a.fixture.Reviewer && now.Before(end) && ((!consuming && !key.Valid) || (consuming && key.Valid && key.String == r.Key)), nil
}

func (p *SyntheticAgent) Reserve(ctx context.Context, r SyntheticRequest) (SyntheticResult, error) {
	if p == nil || p.authority == nil {
		return SyntheticResult{}, fmt.Errorf("synthetic authority unavailable")
	}
	a := p.authority
	return a.transact(ctx, a.fixture.Subject, "reserve", r.Key, r, func(tx *sql.Tx, now time.Time) (SyntheticResult, error) {
		return a.reserveTx(ctx, tx, r, now)
	})
}

// reserveTx is shared by simulation and the opt-in bounded local dispatch claim.
func (a *syntheticAuthority) reserveTx(ctx context.Context, tx *sql.Tx, r SyntheticRequest, now time.Time) (SyntheticResult, error) {
	g, out, err := a.authorize(ctx, tx, r, now)
	if err != nil {
		return SyntheticResult{}, err
	}
	if out == execution.Deny {
		return syntheticDenied("grant denied"), nil
	}
	if out == execution.RequireHuman || r.ApprovalID != "" {
		ok, err := a.approval(ctx, tx, r, now, false)
		if err != nil {
			return SyntheticResult{}, err
		}
		if !ok {
			return SyntheticResult{Outcome: execution.RequireHuman, Reason: "exact unused approval required"}, nil
		}
	}
	balance, err := a.balance(ctx, tx)
	if err != nil {
		return SyntheticResult{}, err
	}
	// Subtraction after invariant checks avoids both Go and SQLite addition
	// overflow (SQLite would otherwise promote an overflowing integer to REAL).
	if balance.Committed < 0 || balance.Outstanding < 0 || balance.Limit != a.fixture.LimitUnits || balance.Committed > balance.Limit || balance.Outstanding > balance.Limit-balance.Committed || r.MaxUnits > balance.Limit-balance.Committed-balance.Outstanding {
		return syntheticDenied("insufficient simulation units"), nil
	}
	_, err = tx.ExecContext(ctx, `UPDATE synthetic_budgets SET outstanding=outstanding+? WHERE tenant_id=? AND budget_id=?`, r.MaxUnits, a.fixture.TenantID, g.BudgetID)
	if err != nil {
		return SyntheticResult{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO synthetic_reservations(tenant_id,subject,request_key,request_digest,grant_id,budget_id,maximum,state) VALUES(?,?,?,?,?,?,?,'reserved')`, a.fixture.TenantID, a.fixture.Subject, r.Key, syntheticHash(r), g.ID, g.BudgetID, r.MaxUnits)
	if err != nil {
		return SyntheticResult{}, err
	}
	if r.ApprovalID != "" {
		res, err := tx.ExecContext(ctx, `UPDATE synthetic_approvals SET consumed_key=? WHERE tenant_id=? AND approval_id=? AND consumed_key IS NULL`, r.Key, a.fixture.TenantID, r.ApprovalID)
		if err != nil {
			return SyntheticResult{}, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return SyntheticResult{}, err
		}
		if n != 1 {
			return SyntheticResult{}, fmt.Errorf("approval consumption conflict")
		}
	}
	return syntheticAllowed("reserved", r.MaxUnits), nil
}

// Settle is the complete simulated consumption. There is no external callback or
// intermediate effect to replay. Revocation committed first prevents settlement;
// settlement committed first is historical and is not undone by later revocation.
// operationKey identifies this settlement attempt, independently of r.Key. A
// fresh attempt after a durable denial needs a new operation key; the old result
// remains stable. State still prevents a second effect across different keys.
func (p *SyntheticAgent) Settle(ctx context.Context, operationKey string, r SyntheticRequest, units int64) (SyntheticResult, error) {
	return p.finish(ctx, operationKey, r, units, false)
}

// Release explicitly cancels an outstanding simulation reservation. It never
// infers failure from timeout, expiry, revocation, missing output or a restart.
func (p *SyntheticAgent) Release(ctx context.Context, operationKey string, r SyntheticRequest) (SyntheticResult, error) {
	return p.finish(ctx, operationKey, r, 0, true)
}

func (p *SyntheticAgent) finish(ctx context.Context, operationKey string, r SyntheticRequest, units int64, release bool) (SyntheticResult, error) {
	if p == nil || p.authority == nil {
		return SyntheticResult{}, fmt.Errorf("synthetic authority unavailable")
	}
	a := p.authority
	op := "settle"
	if release {
		op = "release"
	}
	payload := struct {
		Request SyntheticRequest
		Units   int64
	}{r, units}
	return a.transact(ctx, a.fixture.Subject, op, operationKey, payload, func(tx *sql.Tx, now time.Time) (SyntheticResult, error) {
		return a.finishTx(ctx, tx, now, r, units, release)
	})
}

// finishTx is shared by legacy simulation and the opt-in receipt gate. Call only
// inside transact, after its writer lock and idempotency lookup.
func (a *syntheticAuthority) finishTx(ctx context.Context, tx *sql.Tx, now time.Time, r SyntheticRequest, units int64, release bool) (SyntheticResult, error) {
	state := "settled"
	if release {
		state = "released"
	}
	var digest, status, budget string
	var maximum int64
	err := tx.QueryRowContext(ctx, `SELECT request_digest,state,budget_id,maximum FROM synthetic_reservations WHERE tenant_id=? AND subject=? AND request_key=?`, a.fixture.TenantID, a.fixture.Subject, r.Key).Scan(&digest, &status, &budget, &maximum)
	if errors.Is(err, sql.ErrNoRows) {
		return syntheticDenied("reservation unavailable"), nil
	}
	if err != nil {
		return SyntheticResult{}, err
	}
	if digest != syntheticHash(r) || status != "reserved" || budget != a.fixture.BudgetID || units < 0 || units > maximum {
		return syntheticDenied("reservation outcome conflict"), nil
	}
	if !release {
		_, out, err := a.authorize(ctx, tx, r, now)
		if err != nil {
			return SyntheticResult{}, err
		}
		if out == execution.Deny {
			return syntheticDenied("consumption authority denied"), nil
		}
		if out == execution.RequireHuman || r.ApprovalID != "" {
			ok, err := a.approval(ctx, tx, r, now, true)
			if err != nil {
				return SyntheticResult{}, err
			}
			if !ok {
				return syntheticDenied("consumption approval denied"), nil
			}
		}
	}
	b, err := a.balance(ctx, tx)
	if err != nil {
		return SyntheticResult{}, err
	}
	if b.Committed < 0 || b.Committed > b.Limit || b.Outstanding < maximum || b.Outstanding > b.Limit-b.Committed || units > b.Limit-b.Committed {
		return SyntheticResult{}, fmt.Errorf("invalid synthetic balance")
	}
	_, err = tx.ExecContext(ctx, `UPDATE synthetic_budgets SET committed=committed+?,outstanding=outstanding-? WHERE tenant_id=? AND budget_id=?`, units, maximum, a.fixture.TenantID, budget)
	if err != nil {
		return SyntheticResult{}, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE synthetic_reservations SET state=?,spent=? WHERE tenant_id=? AND subject=? AND request_key=? AND state='reserved'`, state, units, a.fixture.TenantID, a.fixture.Subject, r.Key)
	return syntheticAllowed(state, units), err
}

func (p *SyntheticPrincipal) Revoke(ctx context.Context, operationKey, id string, version int64) (SyntheticResult, error) {
	if p == nil || p.authority == nil {
		return SyntheticResult{}, fmt.Errorf("synthetic authority unavailable")
	}
	a := p.authority
	payload := struct {
		ID      string
		Version int64
	}{id, version}
	return a.transact(ctx, a.fixture.Principal, "revoke", operationKey, payload, func(tx *sql.Tx, _ time.Time) (SyntheticResult, error) {
		var encoded string
		err := tx.QueryRowContext(ctx, `SELECT grant_json FROM synthetic_grants WHERE tenant_id=? AND grant_id=?`, a.fixture.TenantID, id).Scan(&encoded)
		if errors.Is(err, sql.ErrNoRows) {
			return syntheticDenied("grant unavailable"), nil
		}
		if err != nil {
			return SyntheticResult{}, err
		}
		var g SyntheticGrant
		if err = json.Unmarshal([]byte(encoded), &g); err != nil {
			return SyntheticResult{}, err
		}
		if g.Issuer != a.fixture.Principal || g.Version != version {
			return syntheticDenied("revocation scope mismatch"), nil
		}
		_, err = tx.ExecContext(ctx, `UPDATE synthetic_grants SET revoked=1 WHERE tenant_id=? AND grant_id=?`, a.fixture.TenantID, id)
		return syntheticAllowed("revoked", 0), err
	})
}

type syntheticQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (a *syntheticAuthority) balance(ctx context.Context, q syntheticQuerier) (SyntheticBalance, error) {
	var b SyntheticBalance
	err := q.QueryRowContext(ctx, `SELECT limit_units,committed,outstanding FROM synthetic_budgets WHERE tenant_id=? AND budget_id=? AND issuer=?`, a.fixture.TenantID, a.fixture.BudgetID, a.fixture.Principal).Scan(&b.Limit, &b.Committed, &b.Outstanding)
	return b, err
}
func (p *SyntheticAgent) Balance(ctx context.Context) (SyntheticBalance, error) {
	if p == nil || p.authority == nil {
		return SyntheticBalance{}, fmt.Errorf("synthetic authority unavailable")
	}
	return p.authority.balance(ctx, p.authority.db.conn)
}

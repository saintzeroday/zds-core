package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/saintzeroday/zds-core/freeassess"
)

// This file implements freeassess.Store on *DB (SQLite). Free-assessment leads
// are anonymous and public, so these rows are intentionally NOT tenant-scoped.

// Compile-time proof that *DB satisfies the freeassess.Store interface.
var _ freeassess.Store = (*DB)(nil)

func nullTime(t time.Time) sql.NullTime {
	if t.IsZero() {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: t, Valid: true}
}

func fromNullTime(n sql.NullTime) time.Time {
	if n.Valid {
		return n.Time
	}
	return time.Time{}
}

// CreateSubmission inserts a new free-assessment submission.
func (db *DB) CreateSubmission(ctx context.Context, s *freeassess.Submission) error {
	_, err := db.conn.ExecContext(ctx, `
		INSERT INTO free_assessment (
			id, domain, email, email_hash, requester_ip, user_agent,
			state, consent_state, confirm_token_hash, unsub_token_hash,
			token_expires_at, submitted_at, confirmed_at, assessed_at, delivered_at,
			attempt_count, last_error, result_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.Domain, s.Email, s.EmailHash, s.RequesterIP, s.UserAgent,
		s.State, s.ConsentState, s.ConfirmTokenHash, s.UnsubTokenHash,
		nullTime(s.TokenExpiresAt), s.SubmittedAt, nullTime(s.ConfirmedAt),
		nullTime(s.AssessedAt), nullTime(s.DeliveredAt),
		s.AttemptCount, s.LastError, s.ResultJSON,
	)
	return err
}

// UpdateSubmission writes back a submission's mutable fields.
func (db *DB) UpdateSubmission(ctx context.Context, s *freeassess.Submission) error {
	_, err := db.conn.ExecContext(ctx, `
		UPDATE free_assessment SET
			state = ?, consent_state = ?, confirm_token_hash = ?, unsub_token_hash = ?,
			token_expires_at = ?, confirmed_at = ?, assessed_at = ?, delivered_at = ?,
			attempt_count = ?, last_error = ?, result_json = ?
		WHERE id = ?`,
		s.State, s.ConsentState, s.ConfirmTokenHash, s.UnsubTokenHash,
		nullTime(s.TokenExpiresAt), nullTime(s.ConfirmedAt), nullTime(s.AssessedAt),
		nullTime(s.DeliveredAt), s.AttemptCount, s.LastError, s.ResultJSON,
		s.ID,
	)
	return err
}

const freeAssessCols = `id, domain, email, email_hash, requester_ip, user_agent,
	state, consent_state, confirm_token_hash, unsub_token_hash,
	token_expires_at, submitted_at, confirmed_at, assessed_at, delivered_at,
	attempt_count, last_error, result_json`

func scanSubmission(row interface{ Scan(...any) error }) (*freeassess.Submission, error) {
	var s freeassess.Submission
	var tokenExp, confirmedAt, assessedAt, deliveredAt sql.NullTime
	err := row.Scan(
		&s.ID, &s.Domain, &s.Email, &s.EmailHash, &s.RequesterIP, &s.UserAgent,
		&s.State, &s.ConsentState, &s.ConfirmTokenHash, &s.UnsubTokenHash,
		&tokenExp, &s.SubmittedAt, &confirmedAt, &assessedAt, &deliveredAt,
		&s.AttemptCount, &s.LastError, &s.ResultJSON,
	)
	if err != nil {
		return nil, err
	}
	s.TokenExpiresAt = fromNullTime(tokenExp)
	s.ConfirmedAt = fromNullTime(confirmedAt)
	s.AssessedAt = fromNullTime(assessedAt)
	s.DeliveredAt = fromNullTime(deliveredAt)
	return &s, nil
}

// GetSubmission returns a submission by ID, or (nil, nil) if not found.
func (db *DB) GetSubmission(ctx context.Context, id string) (*freeassess.Submission, error) {
	row := db.conn.QueryRowContext(ctx, `SELECT `+freeAssessCols+` FROM free_assessment WHERE id = ?`, id)
	s, err := scanSubmission(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return s, err
}

// GetByConfirmTokenHash returns the submission matching a confirmation token hash.
func (db *DB) GetByConfirmTokenHash(ctx context.Context, hash string) (*freeassess.Submission, error) {
	row := db.conn.QueryRowContext(ctx, `SELECT `+freeAssessCols+` FROM free_assessment WHERE confirm_token_hash = ? AND confirm_token_hash != ''`, hash)
	s, err := scanSubmission(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return s, err
}

// GetByUnsubTokenHash returns the submission matching an unsubscribe token hash.
func (db *DB) GetByUnsubTokenHash(ctx context.Context, hash string) (*freeassess.Submission, error) {
	row := db.conn.QueryRowContext(ctx, `SELECT `+freeAssessCols+` FROM free_assessment WHERE unsub_token_hash = ? AND unsub_token_hash != ''`, hash)
	s, err := scanSubmission(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return s, err
}

// CountByEmailHashSince counts submissions for an email hash since a time.
func (db *DB) CountByEmailHashSince(ctx context.Context, emailHash string, since time.Time) (int, error) {
	var n int
	err := db.conn.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM free_assessment WHERE email_hash = ? AND submitted_at >= ?`,
		emailHash, since).Scan(&n)
	return n, err
}

// CountByIPSince counts submissions from an IP since a time.
func (db *DB) CountByIPSince(ctx context.Context, ip string, since time.Time) (int, error) {
	var n int
	err := db.conn.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM free_assessment WHERE requester_ip = ? AND submitted_at >= ?`,
		ip, since).Scan(&n)
	return n, err
}

// IsSuppressed reports whether an email hash is on the unsubscribe suppression list.
func (db *DB) IsSuppressed(ctx context.Context, emailHash string) (bool, error) {
	var n int
	err := db.conn.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM free_assessment_suppression WHERE email_hash = ?`, emailHash).Scan(&n)
	return n > 0, err
}

// SuppressEmail adds an email hash to the suppression list (idempotent).
func (db *DB) SuppressEmail(ctx context.Context, emailHash string, at time.Time) error {
	_, err := db.conn.ExecContext(ctx,
		`INSERT INTO free_assessment_suppression (email_hash, unsubscribed_at)
		 VALUES (?, ?) ON CONFLICT(email_hash) DO NOTHING`, emailHash, at)
	return err
}

// ClaimQueued atomically moves up to limit rows from 'confirmed'/'queued' to
// 'running' and returns them for a worker to process. The UPDATE...WHERE guard
// makes the claim safe against concurrent workers.
func (db *DB) ClaimQueued(ctx context.Context, limit int) ([]*freeassess.Submission, error) {
	db.upsertMu.Lock()
	defer db.upsertMu.Unlock()

	rows, err := db.conn.QueryContext(ctx,
		`SELECT `+freeAssessCols+` FROM free_assessment
		 WHERE state IN ('confirmed', 'queued') ORDER BY submitted_at ASC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	var out []*freeassess.Submission
	for rows.Next() {
		s, serr := scanSubmission(rows)
		if serr != nil {
			rows.Close()
			return nil, serr
		}
		out = append(out, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for _, s := range out {
		if _, err := db.conn.ExecContext(ctx,
			`UPDATE free_assessment SET state = 'running' WHERE id = ? AND state IN ('confirmed','queued')`,
			s.ID); err != nil {
			return nil, err
		}
		s.State = freeassess.StateRunning
	}
	return out, nil
}

// PurgeOldResults clears result payloads older than the retention window,
// keeping the lead + consent trail. Returns rows affected.
func (db *DB) PurgeOldResults(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := db.conn.ExecContext(ctx,
		`UPDATE free_assessment SET result_json = '' WHERE result_json != '' AND submitted_at < ?`,
		olderThan)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PurgeOldIPs clears requester IP addresses older than the IP retention window
// (90 days) as documented in the free-assessment privacy policy.
func (db *DB) PurgeOldIPs(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := db.conn.ExecContext(ctx,
		`UPDATE free_assessment SET requester_ip = '' WHERE requester_ip != '' AND submitted_at < ?`,
		olderThan)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RequeueStaleRunning returns rows stuck in 'running' (e.g. after a crash or
// restart) back to 'confirmed' so the worker picks them up again.
func (db *DB) RequeueStaleRunning(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := db.conn.ExecContext(ctx,
		`UPDATE free_assessment SET state = 'confirmed' WHERE state = 'running' AND submitted_at < ?`,
		olderThan)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

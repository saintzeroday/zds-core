package freeassess

import (
	"context"
	"encoding/json"
	"time"
)

// maxAttempts caps how many times a confirmed submission is retried before it
// is marked failed.
const maxAttempts = 3

type retentionStore interface {
	PurgeOldResults(ctx context.Context, olderThan time.Time) (int64, error)
}

type ipPurgeStore interface {
	PurgeOldIPs(ctx context.Context, olderThan time.Time) (int64, error)
}

type staleRequeueStore interface {
	RequeueStaleRunning(ctx context.Context, olderThan time.Time) (int64, error)
}

// RunRetentionPurge enforces the documented privacy retention policy:
// clears raw assessment result_json older than 30 days and requester IPs older than 90 days.
func (svc *Service) RunRetentionPurge(ctx context.Context) {
	now := svc.now()
	if ps, ok := svc.store.(retentionStore); ok {
		if n, err := ps.PurgeOldResults(ctx, now.AddDate(0, 0, -30)); err != nil {
			svc.logf("free-assessment 30-day result purge error: %v", err)
		} else if n > 0 {
			svc.logf("free-assessment purged %d result payload(s) older than 30 days", n)
		}
	}
	if ips, ok := svc.store.(ipPurgeStore); ok {
		if n, err := ips.PurgeOldIPs(ctx, now.AddDate(0, 0, -90)); err != nil {
			svc.logf("free-assessment 90-day IP cleanup error: %v", err)
		} else if n > 0 {
			svc.logf("free-assessment cleared requester IPs on %d row(s) older than 90 days", n)
		}
	}
}

// StartWorker runs the assessment queue: on each tick it claims confirmed
// submissions and processes them. It blocks until ctx is cancelled, so callers
// typically run it in a goroutine. This is the ONLY place recon executes, and it
// only ever sees submissions that have passed the double opt-in.
func (svc *Service) StartWorker(ctx context.Context, interval time.Duration, batch int) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	if batch <= 0 {
		batch = 4
	}
	// Requeue any submissions left in 'running' from an unclean shutdown.
	if rs, ok := svc.store.(staleRequeueStore); ok {
		if n, err := rs.RequeueStaleRunning(ctx, svc.now().Add(-10*time.Minute)); err == nil && n > 0 {
			svc.logf("free-assessment requeued %d stale running submission(s)", n)
		}
	}
	// Run retention purge immediately on startup and daily thereafter.
	svc.RunRetentionPurge(ctx)
	purgeTicker := time.NewTicker(24 * time.Hour)
	defer purgeTicker.Stop()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-purgeTicker.C:
			svc.RunRetentionPurge(ctx)
		case <-ticker.C:
			_, _ = svc.ProcessDue(ctx, batch)
		}
	}
}

// ProcessDue claims up to batch confirmed submissions and processes each.
// Returns the number processed. Errors on individual submissions are recorded
// on the row, not returned, so one bad domain never stalls the queue.
func (svc *Service) ProcessDue(ctx context.Context, batch int) (int, error) {
	claimed, err := svc.store.ClaimQueued(ctx, batch)
	if err != nil {
		return 0, err
	}
	for _, sub := range claimed {
		svc.processOne(ctx, sub)
	}
	return len(claimed), nil
}

// processOne runs the assessment for a single confirmed submission, renders the
// report, sends it, and records the outcome. A partial assessment still ships —
// that is by design (see Assess).
func (svc *Service) processOne(ctx context.Context, sub *Submission) {
	sub.AttemptCount++

	result, err := svc.assessor.Assess(ctx, sub.Domain)
	if err != nil {
		svc.failOrRetry(ctx, sub, "assess: "+err.Error())
		return
	}
	sub.AssessedAt = svc.now()

	// Render once up front so a broken report fails before a token is minted.
	if _, err := RenderHTML(result, ""); err != nil {
		svc.failOrRetry(ctx, sub, "render html: "+err.Error())
		return
	}
	pdf, err := RenderPDF(result)
	if err != nil {
		// PDF is a nice-to-have; ship the HTML report without it rather than fail.
		svc.logf("free-assessment pdf render failed: id=%s err=%v", sub.ID, err)
		pdf = nil
	}

	// Mint the unsubscribe token now so its raw value goes only into this email
	// and is never stored (we keep the hash).
	rawUnsub := svc.newToken()
	sub.UnsubTokenHash = hashString(rawUnsub)
	unsubURL := svc.cfg.BaseURL + "/free-assessment/unsubscribe?token=" + rawUnsub

	// Re-render HTML with the unsubscribe link embedded.
	htmlBody, err := RenderHTML(result, unsubURL)
	if err != nil {
		svc.failOrRetry(ctx, sub, "render html: "+err.Error())
		return
	}

	// Re-check suppression right before sending in case the user unsubscribed while assessment was running.
	if suppressed, err := svc.store.IsSuppressed(ctx, sub.EmailHash); err != nil {
		svc.failOrRetry(ctx, sub, "check suppression before send: "+err.Error())
		return
	} else if suppressed {
		sub.State = StateUnsubscribed
		sub.ConsentState = ConsentUnsubscribed
		sub.LastError = ""
		_ = svc.store.UpdateSubmission(ctx, sub)
		svc.logf("free-assessment delivery skipped (unsubscribed during run): id=%s", sub.ID)
		return
	}

	if svc.mailer != nil {
		if err := svc.mailer.SendReport(ctx, sub.Email, sub.Domain, htmlBody, pdf, unsubURL); err != nil {
			svc.failOrRetry(ctx, sub, "send report: "+err.Error())
			return
		}
	}

	sub.State = StateDelivered
	sub.DeliveredAt = svc.now()
	sub.LastError = ""
	if data, mErr := json.Marshal(result); mErr == nil {
		sub.ResultJSON = string(data)
	}
	if err := svc.store.UpdateSubmission(ctx, sub); err != nil {
		svc.logf("free-assessment update after delivery failed: id=%s err=%v", sub.ID, err)
		return
	}
	svc.logf("free-assessment delivered: id=%s domain=%s score=%d", sub.ID, sub.Domain, result.PostureScore)
}

// failOrRetry records an error and either requeues the submission for another
// attempt or marks it failed once attempts are exhausted.
func (svc *Service) failOrRetry(ctx context.Context, sub *Submission, reason string) {
	sub.LastError = reason
	if sub.AttemptCount >= maxAttempts {
		sub.State = StateFailed
		svc.logf("free-assessment failed permanently: id=%s attempts=%d reason=%q", sub.ID, sub.AttemptCount, reason)
	} else {
		// Back to the queue for the next tick.
		sub.State = StateConfirmed
		svc.logf("free-assessment retry scheduled: id=%s attempt=%d reason=%q", sub.ID, sub.AttemptCount, reason)
	}
	_ = svc.store.UpdateSubmission(ctx, sub)
}

package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/saintzeroday/zds-core/freeassess"
)

// Public, unauthenticated lead-generation endpoints for the free external
// assessment. Everything here is deliberately reachable without an API key —
// abuse controls live in freeassess.Service (validation, denylist, per-IP and
// per-email rate limits) plus the freeAssessLimiter burst guard below.

// freeAssessRateLimit wraps a public free-assessment handler with a per-IP
// burst limiter (10/min). Returns 429 when exceeded. This sits in front of the
// heavier store-backed hourly/daily limits in freeassess.Service.
func (s *Server) freeAssessRateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.freeAssessLimiter != nil && !s.freeAssessLimiter.allow(s.freeAssessClientIP(r)) {
			writeError(w, http.StatusTooManyRequests, "too many requests — please try again later")
			return
		}
		next(w, r)
	}
}

type freeAssessSubmitRequest struct {
	Domain string `json:"domain"`
	Email  string `json:"email"`
}

// handleFreeAssessSubmit accepts a domain + email and kicks off the double
// opt-in flow. It never runs reconnaissance itself — that waits for the
// confirmation click.
func (s *Server) handleFreeAssessSubmit(w http.ResponseWriter, r *http.Request) {
	if s.freeAssess == nil {
		writeError(w, http.StatusServiceUnavailable, "free assessment is not enabled")
		return
	}

	var req freeAssessSubmitRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)) // 8 KB is plenty
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	ip := s.freeAssessClientIP(r)
	ua := r.Header.Get("User-Agent")

	res, err := s.freeAssess.Submit(r.Context(), strings.TrimSpace(req.Domain), strings.TrimSpace(req.Email), ip, ua)
	switch {
	case err == nil:
		writeJSON(w, http.StatusAccepted, map[string]any{
			"id":      res.ID,
			"state":   res.State,
			"message": "Check your email and click the confirmation link to receive your report.",
		})
	case errors.Is(err, freeassess.ErrSuppressed):
		// Do not reveal suppression — respond the same as success to prevent
		// email-status enumeration.
		writeJSON(w, http.StatusAccepted, map[string]any{
			"message": "Check your email and click the confirmation link to receive your report.",
		})
	case errors.Is(err, freeassess.ErrInvalidDomain):
		writeError(w, http.StatusBadRequest, publicReason(err, "please enter a valid domain name"))
	case errors.Is(err, freeassess.ErrInvalidEmail):
		writeError(w, http.StatusBadRequest, "please enter a valid email address")
	case errors.Is(err, freeassess.ErrRateLimited):
		writeError(w, http.StatusTooManyRequests, "too many requests — please try again later")
	default:
		writeError(w, http.StatusInternalServerError, "could not process your request")
	}
}

// handleFreeAssessStatus returns the lifecycle state of a submission. It never
// returns findings — those go only to the confirmed email address.
func (s *Server) handleFreeAssessStatus(w http.ResponseWriter, r *http.Request) {
	if s.freeAssess == nil {
		writeError(w, http.StatusServiceUnavailable, "free assessment is not enabled")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing id")
		return
	}
	state, err := s.freeAssess.Status(r.Context(), id)
	if err != nil {
		// Uniform 404 whether the ID is malformed or simply unknown.
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "state": state})
}

// handleFreeAssessConfirm renders a confirmation button on GET (so automated
// email security link scanners cannot accidentally confirm a request) and
// enqueues the assessment on POST.
func (s *Server) handleFreeAssessConfirm(w http.ResponseWriter, r *http.Request) {
	if s.freeAssess == nil {
		writeError(w, http.StatusServiceUnavailable, "free assessment is not enabled")
		return
	}
	if r.Method == http.MethodGet {
		token := strings.TrimSpace(r.URL.Query().Get("token"))
		if token == "" {
			writeError(w, http.StatusBadRequest, "missing token")
			return
		}
		writeFreeAssessActionPage(w, "Confirm your security snapshot",
			"Click below to confirm your email address and start your passive external security snapshot.",
			"/free-assessment/confirm", token, "Confirm and run my snapshot")
		return
	}
	_ = r.ParseForm()
	token := strings.TrimSpace(r.FormValue("token"))
	if token == "" {
		token = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if token == "" {
		writeError(w, http.StatusBadRequest, "missing token")
		return
	}
	if err := s.freeAssess.Confirm(r.Context(), token); err != nil {
		writeFreeAssessPage(w, http.StatusBadRequest,
			"Link invalid or expired",
			"This confirmation link is no longer valid. Please request a new assessment.")
		return
	}
	writeFreeAssessPage(w, http.StatusOK,
		"You're confirmed",
		"Thanks — your report is being generated and will arrive by email shortly.")
}

// handleFreeAssessUnsubscribe renders a button on GET (defeating link scanners)
// and removes the email from future contact on POST.
func (s *Server) handleFreeAssessUnsubscribe(w http.ResponseWriter, r *http.Request) {
	if s.freeAssess == nil {
		writeError(w, http.StatusServiceUnavailable, "free assessment is not enabled")
		return
	}
	if r.Method == http.MethodGet {
		token := strings.TrimSpace(r.URL.Query().Get("token"))
		if token == "" {
			writeError(w, http.StatusBadRequest, "missing token")
			return
		}
		writeFreeAssessActionPage(w, "Unsubscribe",
			"Click below to stop receiving any further emails from us.",
			"/free-assessment/unsubscribe", token, "Confirm unsubscribe")
		return
	}
	_ = r.ParseForm()
	token := strings.TrimSpace(r.FormValue("token"))
	if token == "" {
		token = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if token == "" {
		writeError(w, http.StatusBadRequest, "missing token")
		return
	}
	if err := s.freeAssess.Unsubscribe(r.Context(), token); err != nil {
		writeFreeAssessPage(w, http.StatusBadRequest,
			"Link invalid",
			"We couldn't process that unsubscribe link.")
		return
	}
	writeFreeAssessPage(w, http.StatusOK,
		"Unsubscribed",
		"You won't receive any further emails from us. Sorry to see you go.")
}

func writeFreeAssessActionPage(w http.ResponseWriter, title, body, actionPath, token, buttonLabel string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<!doctype html><html lang="en"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width, initial-scale=1">` +
		`<title>` + htmlEscape(title) + `</title>` +
		`<style>body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1220;color:#e6edf3;` +
		`display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:24px}` +
		`.card{max-width:480px;background:#111a2e;border:1px solid #1f2a44;border-radius:12px;padding:32px;text-align:center}` +
		`h1{font-size:20px;margin:0 0 12px}p{color:#9fb0c7;line-height:1.5;margin:0 0 20px}` +
		`button{background:#0969da;color:#fff;border:none;border-radius:8px;padding:12px 22px;font-size:15px;font-weight:600;cursor:pointer}` +
		`button:hover{background:#1f7ae0}</style></head>` +
		`<body><div class="card"><h1>` + htmlEscape(title) + `</h1><p>` + htmlEscape(body) + `</p>` +
		`<form method="POST" action="` + htmlEscape(actionPath) + `">` +
		`<input type="hidden" name="token" value="` + htmlEscape(token) + `">` +
		`<button type="submit">` + htmlEscape(buttonLabel) + `</button></form></div></body></html>`))
}

// publicReason returns the validation detail when safe, else a fallback. The
// domain-validation messages are non-sensitive and user-helpful, so we surface
// them.
func publicReason(err error, fallback string) string {
	msg := err.Error()
	if i := strings.Index(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	if msg == "" {
		return fallback
	}
	return msg
}

// writeFreeAssessPage renders a tiny standalone HTML confirmation page for the
// email-link flows (no dependency on the dashboard templates).
func writeFreeAssessPage(w http.ResponseWriter, status int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`<!doctype html><html lang="en"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width, initial-scale=1">` +
		`<title>` + htmlEscape(title) + `</title>` +
		`<style>body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1220;color:#e6edf3;` +
		`display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:24px}` +
		`.card{max-width:480px;background:#111a2e;border:1px solid #1f2a44;border-radius:12px;padding:32px;text-align:center}` +
		`h1{font-size:20px;margin:0 0 12px}p{color:#9fb0c7;line-height:1.5;margin:0}</style></head>` +
		`<body><div class="card"><h1>` + htmlEscape(title) + `</h1><p>` + htmlEscape(body) + `</p></div></body></html>`))
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}

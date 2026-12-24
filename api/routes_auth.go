package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/saintzeroday/zds-core/auth"
)

const (
	maxFailedLogins   = 5
	accountLockoutDur = 15 * time.Minute
)

// handleAuthLogin accepts email+password, validates credentials via the auth
// manager, creates a session, and returns the session token plus user info.
func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Email == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "email and password are required")
		return
	}

	// Check account lockout before attempting authentication.
	s.loginMu.Lock()
	attempt := s.loginAttempts[req.Email]
	if attempt != nil && time.Now().Before(attempt.lockedUntil) {
		s.loginMu.Unlock()
		writeError(w, http.StatusTooManyRequests, "account temporarily locked, try again later")
		return
	}
	s.loginMu.Unlock()

	user, err := s.authMgr.Authenticate(req.Email, req.Password)
	if err != nil {
		// Increment failed login counter and lock if threshold exceeded.
		s.loginMu.Lock()
		s.reapLoginAttemptsLocked()
		if s.loginAttempts[req.Email] == nil {
			s.loginAttempts[req.Email] = &loginAttempt{}
		}
		s.loginAttempts[req.Email].failures++
		if s.loginAttempts[req.Email].failures >= maxFailedLogins {
			s.loginAttempts[req.Email].lockedUntil = time.Now().Add(accountLockoutDur)
		}
		s.loginMu.Unlock()
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	// Reset failed login counter on successful authentication.
	s.loginMu.Lock()
	delete(s.loginAttempts, req.Email)
	s.loginMu.Unlock()

	sess, token, err := s.authMgr.CreateSession(user.ID, user.TenantID, clientIP(r), r.UserAgent())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "zds_session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Expires:  sess.ExpiresAt,
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"token":      token,
		"expires_at": sess.ExpiresAt.Format(time.RFC3339),
		"user": map[string]interface{}{
			"id":           user.ID,
			"email":        user.Email,
			"display_name": user.DisplayName,
			"role":         user.Role,
			"tenant_id":    user.TenantID,
		},
	})
}

// reapLoginAttemptsLocked drops entries that are no longer actively locked once
// the map grows large, bounding memory from many distinct (attacker-supplied)
// emails. Currently-locked accounts are kept. Caller must hold s.loginMu.
func (s *Server) reapLoginAttemptsLocked() {
	if len(s.loginAttempts) < 1024 {
		return
	}
	now := time.Now()
	for email, a := range s.loginAttempts {
		if now.After(a.lockedUntil) { // lockout expired or never locked
			delete(s.loginAttempts, email)
		}
	}
}

// handleAuthLogout invalidates the current session.
func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("zds_session")
	if err == nil && cookie.Value != "" {
		_ = s.authMgr.InvalidateSession(cookie.Value)
	}

	// Also check Authorization header for Bearer token sessions.
	if authHeader := r.Header.Get("Authorization"); len(authHeader) > 7 && authHeader[:7] == "Bearer " {
		_ = s.authMgr.InvalidateSession(authHeader[7:])
	}

	// Clear the cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     "zds_session",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})

	writeJSON(w, http.StatusOK, map[string]string{"status": "logged out"})
}

// handleAuthMe returns information about the currently authenticated user.
func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r)
	if user == nil {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"id":           user.ID,
		"email":        user.Email,
		"display_name": user.DisplayName,
		"role":         user.Role,
		"tenant_id":    user.TenantID,
		"status":       user.Status,
		"mfa_enabled":  user.MFAEnabled,
		"created_at":   user.CreatedAt.Format(time.RFC3339),
	})
}

// handleCreateUser creates a new user (admin only).
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email       string `json:"email"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
		TenantID    int64  `json:"tenant_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Email == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "email and password are required")
		return
	}
	if req.Role == "" {
		req.Role = auth.RoleViewer
	}

	// Validate role.
	validRole := false
	for _, r := range auth.ValidRoles() {
		if req.Role == r {
			validRole = true
			break
		}
	}
	if !validRole {
		writeError(w, http.StatusBadRequest, "invalid role")
		return
	}

	if err := auth.ValidatePasswordStrength(req.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	tid := req.TenantID
	if tid == 0 {
		tid = 1
	}

	user := &auth.User{
		Email:       req.Email,
		DisplayName: req.DisplayName,
		Role:        req.Role,
		TenantID:    tid,
		Status:      auth.StatusActive,
	}

	if err := s.authMgr.CreateUser(user, req.Password); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create user")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"id":           user.ID,
		"email":        user.Email,
		"display_name": user.DisplayName,
		"role":         user.Role,
		"tenant_id":    user.TenantID,
	})
}

// handleListUsers returns all users for the requesting user's tenant (admin only).
func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	user := userFromContext(r)
	if user == nil {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}

	users, err := s.authMgr.ListUsers(user.TenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list users")
		return
	}

	// Strip password hashes and secrets from response.
	result := make([]map[string]interface{}, len(users))
	for i, u := range users {
		result[i] = map[string]interface{}{
			"id":           u.ID,
			"email":        u.Email,
			"display_name": u.DisplayName,
			"role":         u.Role,
			"status":       u.Status,
			"tenant_id":    u.TenantID,
			"created_at":   u.CreatedAt.Format(time.RFC3339),
		}
	}

	writeJSON(w, http.StatusOK, result)
}

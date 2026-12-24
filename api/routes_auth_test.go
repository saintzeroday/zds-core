package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/auth"
)

// mockAuthManager implements AuthManager for testing.
type mockAuthManager struct {
	users    map[int64]*auth.User
	sessions map[string]*auth.Session // keyed by token
	secret   []byte
}

func newMockAuthManager() *mockAuthManager {
	hash, _ := auth.HashPassword("ValidPass123!")
	admin := &auth.User{
		ID:           1,
		TenantID:     1,
		Email:        "admin@example.com",
		PasswordHash: hash,
		DisplayName:  "Admin",
		Role:         auth.RoleAdmin,
		Status:       auth.StatusActive,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}
	viewer := &auth.User{
		ID:           2,
		TenantID:     1,
		Email:        "viewer@example.com",
		PasswordHash: hash,
		DisplayName:  "Viewer",
		Role:         auth.RoleViewer,
		Status:       auth.StatusActive,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}
	return &mockAuthManager{
		users:    map[int64]*auth.User{1: admin, 2: viewer},
		sessions: make(map[string]*auth.Session),
		secret:   []byte("test-jwt-secret-key-1234"),
	}
}

func (m *mockAuthManager) Authenticate(email, password string) (*auth.User, error) {
	for _, u := range m.users {
		if u.Email == email {
			if auth.CheckPassword(u.PasswordHash, password) {
				return u, nil
			}
			return nil, errors.New("invalid password")
		}
	}
	return nil, errors.New("user not found")
}

func (m *mockAuthManager) CreateSession(userID, tenantID int64, ip, userAgent string) (*auth.Session, string, error) {
	token, _ := auth.GenerateSessionToken()
	sess := &auth.Session{
		ID:        "sess-1",
		UserID:    userID,
		TenantID:  tenantID,
		TokenHash: auth.HashToken(token),
		IPAddress: ip,
		UserAgent: userAgent,
		ExpiresAt: time.Now().Add(24 * time.Hour),
		CreatedAt: time.Now(),
	}
	m.sessions[token] = sess
	return sess, token, nil
}

func (m *mockAuthManager) ValidateSession(token string) (*auth.Session, error) {
	sess, ok := m.sessions[token]
	if !ok {
		return nil, errors.New("session not found")
	}
	if time.Now().After(sess.ExpiresAt) {
		return nil, errors.New("session expired")
	}
	return sess, nil
}

func (m *mockAuthManager) InvalidateSession(token string) error {
	delete(m.sessions, token)
	return nil
}

func (m *mockAuthManager) GetUser(id int64) (*auth.User, error) {
	u, ok := m.users[id]
	if !ok {
		return nil, errors.New("user not found")
	}
	return u, nil
}

func (m *mockAuthManager) ListUsers(tenantID int64) ([]auth.User, error) {
	var result []auth.User
	for _, u := range m.users {
		if u.TenantID == tenantID {
			result = append(result, *u)
		}
	}
	return result, nil
}

func (m *mockAuthManager) CreateUser(user *auth.User, password string) error {
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	user.PasswordHash = hash
	user.ID = int64(len(m.users) + 1)
	user.CreatedAt = time.Now()
	user.UpdatedAt = time.Now()
	m.users[user.ID] = user
	return nil
}

func (m *mockAuthManager) JWTSecret() []byte {
	return m.secret
}

// helper to create a server with mock auth manager.
func testAuthServer(t *testing.T) (*Server, *mockAuthManager) {
	t.Helper()
	db := testDB(t)
	am := newMockAuthManager()
	srv := NewServer(db, WithAuthManager(am), WithAPIKey("test-api-key"))
	return srv, am
}

// helper to login and get a session token.
func loginHelper(t *testing.T, srv *Server) string {
	t.Helper()
	body := `{"email":"admin@example.com","password":"ValidPass123!"}`
	req := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("login failed: status=%d body=%s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("login response decode error: %v", err)
	}
	token, ok := resp["token"].(string)
	if !ok || token == "" {
		t.Fatal("login response missing token")
	}
	return token
}

func TestAuthLoginHandler(t *testing.T) {
	srv, _ := testAuthServer(t)

	t.Run("valid credentials", func(t *testing.T) {
		body := `{"email":"admin@example.com","password":"ValidPass123!"}`
		req := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("handleAuthLogin status = %d, want %d", w.Code, http.StatusOK)
		}

		var resp map[string]interface{}
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatalf("response decode error: %v", err)
		}
		if _, ok := resp["token"]; !ok {
			t.Error("handleAuthLogin response missing token")
		}
		user, ok := resp["user"].(map[string]interface{})
		if !ok {
			t.Fatal("handleAuthLogin response missing user")
		}
		if user["email"] != "admin@example.com" {
			t.Errorf("handleAuthLogin user email = %v, want admin@example.com", user["email"])
		}

		// Check session cookie is set.
		cookies := w.Result().Cookies()
		found := false
		for _, c := range cookies {
			if c.Name == "zds_session" && c.Value != "" {
				found = true
			}
		}
		if !found {
			t.Error("handleAuthLogin did not set zds_session cookie")
		}
	})

	t.Run("invalid credentials", func(t *testing.T) {
		body := `{"email":"admin@example.com","password":"WrongPassword1"}`
		req := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Errorf("handleAuthLogin status = %d, want %d", w.Code, http.StatusUnauthorized)
		}
	})

	t.Run("missing fields", func(t *testing.T) {
		body := `{"email":"admin@example.com"}`
		req := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Errorf("handleAuthLogin status = %d, want %d", w.Code, http.StatusBadRequest)
		}
	})

	t.Run("empty body", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Errorf("handleAuthLogin status = %d, want %d", w.Code, http.StatusBadRequest)
		}
	})
}

func TestAuthLogoutHandler(t *testing.T) {
	srv, _ := testAuthServer(t)
	token := loginHelper(t, srv)

	req := httptest.NewRequest("POST", "/api/v1/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: "zds_session", Value: token})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("handleAuthLogout status = %d, want %d", w.Code, http.StatusOK)
	}

	// Session should now be invalid — /me should fail.
	req2 := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	req2.AddCookie(&http.Cookie{Name: "zds_session", Value: token})
	w2 := httptest.NewRecorder()
	srv.ServeHTTP(w2, req2)

	if w2.Code != http.StatusUnauthorized {
		t.Errorf("after logout, /auth/me status = %d, want %d", w2.Code, http.StatusUnauthorized)
	}
}

func TestAuthMeHandler(t *testing.T) {
	srv, _ := testAuthServer(t)

	t.Run("authenticated", func(t *testing.T) {
		token := loginHelper(t, srv)
		req := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
		req.AddCookie(&http.Cookie{Name: "zds_session", Value: token})
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("handleAuthMe status = %d, want %d", w.Code, http.StatusOK)
		}

		var resp map[string]interface{}
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatalf("response decode error: %v", err)
		}
		if resp["email"] != "admin@example.com" {
			t.Errorf("handleAuthMe email = %v, want admin@example.com", resp["email"])
		}
		if resp["role"] != "admin" {
			t.Errorf("handleAuthMe role = %v, want admin", resp["role"])
		}
		// Ensure password hash is not exposed.
		if _, ok := resp["password_hash"]; ok {
			t.Error("handleAuthMe exposes password_hash")
		}
	})

	t.Run("unauthenticated", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Errorf("handleAuthMe unauthenticated status = %d, want %d", w.Code, http.StatusUnauthorized)
		}
	})

	t.Run("bearer jwt", func(t *testing.T) {
		claims := auth.Claims{
			UserID:    1,
			TenantID:  1,
			Role:      auth.RoleAdmin,
			Email:     "admin@example.com",
			ExpiresAt: time.Now().Add(time.Hour).Unix(),
			IssuedAt:  time.Now().Unix(),
		}
		token, err := auth.GenerateJWT(claims, []byte("test-jwt-secret-key-1234"))
		if err != nil {
			t.Fatalf("GenerateJWT error: %v", err)
		}

		req := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("handleAuthMe with JWT status = %d, want %d", w.Code, http.StatusOK)
		}
	})
}

func TestRequireRoleMiddleware(t *testing.T) {
	srv, _ := testAuthServer(t)

	t.Run("admin can access admin-only routes", func(t *testing.T) {
		token := loginHelper(t, srv)
		req := httptest.NewRequest("GET", "/api/v1/users", nil)
		req.AddCookie(&http.Cookie{Name: "zds_session", Value: token})
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("admin accessing /users status = %d, want %d", w.Code, http.StatusOK)
		}
	})

	t.Run("viewer cannot access admin-only routes", func(t *testing.T) {
		// Login as viewer.
		body := `{"email":"viewer@example.com","password":"ValidPass123!"}`
		req := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("viewer login failed: status=%d", w.Code)
		}
		var resp map[string]interface{}
		json.NewDecoder(w.Body).Decode(&resp)
		viewerToken := resp["token"].(string)

		req2 := httptest.NewRequest("GET", "/api/v1/users", nil)
		req2.AddCookie(&http.Cookie{Name: "zds_session", Value: viewerToken})
		w2 := httptest.NewRecorder()
		srv.ServeHTTP(w2, req2)

		if w2.Code != http.StatusForbidden {
			t.Errorf("viewer accessing /users status = %d, want %d", w2.Code, http.StatusForbidden)
		}
	})

	t.Run("api key is treated as admin on role-protected routes", func(t *testing.T) {
		// The shared API key is the single full-admin credential when no user
		// store is configured, so it satisfies role gates (a viewer session, by
		// contrast, is denied above). This keeps RBAC coherent: the same key that
		// can reach ungated routes also passes role gates, instead of 403-ing the
		// legitimate operator on /users while leaving the action reachable elsewhere.
		req := httptest.NewRequest("GET", "/api/v1/users", nil)
		req.Header.Set("X-API-Key", "test-api-key")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("api key (admin principal) accessing role-protected route status = %d, want %d", w.Code, http.StatusOK)
		}
	})
}

func TestAuthFallbackToAPIKey(t *testing.T) {
	srv, _ := testAuthServer(t)

	t.Run("api key in header works", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/health", nil)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		// Health is unauthenticated, so test with an auth-required endpoint.
		req = httptest.NewRequest("GET", "/api/v1/assets", nil)
		req.Header.Set("X-API-Key", "test-api-key")
		w = httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code == http.StatusUnauthorized {
			t.Error("API key in header should authenticate, got 401")
		}
	})

	t.Run("api key in query param rejected", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/assets?api_key=test-api-key", nil)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Errorf("API key in query param should be rejected, got %d", w.Code)
		}
	})

	t.Run("invalid api key rejected", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/assets", nil)
		req.Header.Set("X-API-Key", "wrong-key")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Errorf("invalid API key status = %d, want %d", w.Code, http.StatusUnauthorized)
		}
	})

	t.Run("no credentials rejected", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/assets", nil)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Errorf("no credentials status = %d, want %d", w.Code, http.StatusUnauthorized)
		}
	})
}

func TestCreateUserHandler(t *testing.T) {
	srv, _ := testAuthServer(t)
	token := loginHelper(t, srv)

	t.Run("admin creates user", func(t *testing.T) {
		body := `{"email":"new@example.com","password":"NewPassword123!","display_name":"New User","role":"analyst"}`
		req := httptest.NewRequest("POST", "/api/v1/users", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: "zds_session", Value: token})
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusCreated {
			t.Errorf("handleCreateUser status = %d, want %d, body = %s", w.Code, http.StatusCreated, w.Body.String())
		}

		var resp map[string]interface{}
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatalf("response decode error: %v", err)
		}
		if resp["email"] != "new@example.com" {
			t.Errorf("handleCreateUser email = %v, want new@example.com", resp["email"])
		}
		if resp["role"] != "analyst" {
			t.Errorf("handleCreateUser role = %v, want analyst", resp["role"])
		}
	})

	t.Run("weak password rejected", func(t *testing.T) {
		body := `{"email":"weak@example.com","password":"short"}`
		req := httptest.NewRequest("POST", "/api/v1/users", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: "zds_session", Value: token})
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Errorf("weak password status = %d, want %d", w.Code, http.StatusBadRequest)
		}
	})

	t.Run("invalid role rejected", func(t *testing.T) {
		body := `{"email":"bad@example.com","password":"ValidPass123!","role":"superadmin"}`
		req := httptest.NewRequest("POST", "/api/v1/users", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: "zds_session", Value: token})
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Errorf("invalid role status = %d, want %d", w.Code, http.StatusBadRequest)
		}
	})
}

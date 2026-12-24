package auth

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestHashPassword(t *testing.T) {
	t.Helper()

	hash, err := HashPassword("SecurePass123!")
	if err != nil {
		t.Fatalf("HashPassword() error = %v", err)
	}
	if hash == "" {
		t.Error("HashPassword() returned empty hash")
	}
	if hash == "SecurePass123!" {
		t.Error("HashPassword() returned plaintext")
	}
}

func TestCheckPassword(t *testing.T) {
	hash, err := HashPassword("TestPassword1")
	if err != nil {
		t.Fatalf("HashPassword() error = %v", err)
	}

	tests := []struct {
		name     string
		hash     string
		password string
		want     bool
	}{
		{"correct password", hash, "TestPassword1", true},
		{"wrong password", hash, "WrongPassword1", false},
		{"empty password", hash, "", false},
		{"invalid hash", "notahash", "TestPassword1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CheckPassword(tt.hash, tt.password)
			if got != tt.want {
				t.Errorf("CheckPassword(%q, %q) = %v, want %v", tt.hash, tt.password, got, tt.want)
			}
		})
	}
}

func TestValidatePasswordStrength(t *testing.T) {
	tests := []struct {
		name     string
		password string
		wantErr  bool
		errMsg   string
	}{
		{"valid password", "SecurePass123", false, ""},
		{"too short", "Short1Ab", true, "at least 12"},
		{"no uppercase", "alllowercase1", true, "uppercase"},
		{"no lowercase", "ALLUPPERCASE1", true, "lowercase"},
		{"no digit", "NoDigitsHereABC", true, "digit"},
		{"exactly 12 chars", "Abcdefghij1k", false, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePasswordStrength(tt.password)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidatePasswordStrength(%q) error = %v, wantErr %v", tt.password, err, tt.wantErr)
				return
			}
			if tt.wantErr && !strings.Contains(err.Error(), tt.errMsg) {
				t.Errorf("ValidatePasswordStrength(%q) error = %q, want containing %q", tt.password, err.Error(), tt.errMsg)
			}
		})
	}
}

func TestGenerateAPIKey(t *testing.T) {
	key, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey() error = %v", err)
	}
	if len(key) != 64 {
		t.Errorf("GenerateAPIKey() length = %d, want 64", len(key))
	}
	if _, err := hex.DecodeString(key); err != nil {
		t.Errorf("GenerateAPIKey() not valid hex: %v", err)
	}

	// uniqueness
	key2, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey() second call error = %v", err)
	}
	if key == key2 {
		t.Error("GenerateAPIKey() returned duplicate keys")
	}
}

func TestGenerateSessionToken(t *testing.T) {
	token, err := GenerateSessionToken()
	if err != nil {
		t.Fatalf("GenerateSessionToken() error = %v", err)
	}
	if len(token) != 64 {
		t.Errorf("GenerateSessionToken() length = %d, want 64", len(token))
	}
	if _, err := hex.DecodeString(token); err != nil {
		t.Errorf("GenerateSessionToken() not valid hex: %v", err)
	}
}

func TestHashToken(t *testing.T) {
	token := "abc123"
	hash1 := HashToken(token)
	hash2 := HashToken(token)
	if hash1 != hash2 {
		t.Errorf("HashToken(%q) not deterministic: %q != %q", token, hash1, hash2)
	}
	if len(hash1) != 64 {
		t.Errorf("HashToken(%q) length = %d, want 64", token, len(hash1))
	}
	if _, err := hex.DecodeString(hash1); err != nil {
		t.Errorf("HashToken(%q) not valid hex: %v", token, err)
	}

	// different input produces different hash
	other := HashToken("different")
	if hash1 == other {
		t.Error("HashToken() returned same hash for different inputs")
	}
}

func TestHasPermission(t *testing.T) {
	tests := []struct {
		name     string
		role     string
		resource string
		action   string
		want     bool
	}{
		{"admin can manage assets", RoleAdmin, ResourceAssets, ActionManage, true},
		{"admin can read findings", RoleAdmin, ResourceFindings, ActionRead, true},
		{"admin can delete users", RoleAdmin, ResourceUsers, ActionDelete, true},
		{"analyst can read assets", RoleAnalyst, ResourceAssets, ActionRead, true},
		{"analyst can create findings", RoleAnalyst, ResourceFindings, ActionCreate, true},
		{"analyst can update findings", RoleAnalyst, ResourceFindings, ActionUpdate, true},
		{"analyst can delete findings", RoleAnalyst, ResourceFindings, ActionDelete, true},
		{"analyst cannot write settings", RoleAnalyst, ResourceSettings, ActionUpdate, false},
		{"analyst cannot delete settings", RoleAnalyst, ResourceSettings, ActionDelete, false},
		{"analyst cannot manage users", RoleAnalyst, ResourceUsers, ActionManage, false},
		{"viewer can read assets", RoleViewer, ResourceAssets, ActionRead, true},
		{"viewer cannot create assets", RoleViewer, ResourceAssets, ActionCreate, false},
		{"viewer cannot delete findings", RoleViewer, ResourceFindings, ActionDelete, false},
		{"api_only can read assets", RoleAPIOnly, ResourceAssets, ActionRead, true},
		{"api_only cannot create assets", RoleAPIOnly, ResourceAssets, ActionCreate, false},
		{"unknown role denied", "unknown", ResourceAssets, ActionRead, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := HasPermission(tt.role, tt.resource, tt.action)
			if got != tt.want {
				t.Errorf("HasPermission(%q, %q, %q) = %v, want %v", tt.role, tt.resource, tt.action, got, tt.want)
			}
		})
	}
}

func TestGenerateValidateJWT(t *testing.T) {
	secret := []byte("test-secret-key-for-jwt")
	claims := Claims{
		UserID:    42,
		TenantID:  1,
		Role:      RoleAdmin,
		Email:     "admin@example.com",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
		IssuedAt:  time.Now().Unix(),
	}

	token, err := GenerateJWT(claims, secret)
	if err != nil {
		t.Fatalf("GenerateJWT() error = %v", err)
	}
	if token == "" {
		t.Fatal("GenerateJWT() returned empty token")
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("GenerateJWT() token has %d parts, want 3", len(parts))
	}

	got, err := ValidateJWT(token, secret)
	if err != nil {
		t.Fatalf("ValidateJWT() error = %v", err)
	}
	if got.UserID != claims.UserID {
		t.Errorf("ValidateJWT() UserID = %d, want %d", got.UserID, claims.UserID)
	}
	if got.TenantID != claims.TenantID {
		t.Errorf("ValidateJWT() TenantID = %d, want %d", got.TenantID, claims.TenantID)
	}
	if got.Role != claims.Role {
		t.Errorf("ValidateJWT() Role = %q, want %q", got.Role, claims.Role)
	}
	if got.Email != claims.Email {
		t.Errorf("ValidateJWT() Email = %q, want %q", got.Email, claims.Email)
	}
}

func TestValidateJWTExpired(t *testing.T) {
	secret := []byte("test-secret-key-for-jwt")
	claims := Claims{
		UserID:    1,
		TenantID:  1,
		Role:      RoleViewer,
		Email:     "viewer@example.com",
		ExpiresAt: time.Now().Add(-time.Hour).Unix(),
		IssuedAt:  time.Now().Add(-2 * time.Hour).Unix(),
	}

	token, err := GenerateJWT(claims, secret)
	if err != nil {
		t.Fatalf("GenerateJWT() error = %v", err)
	}

	_, err = ValidateJWT(token, secret)
	if err == nil {
		t.Error("ValidateJWT() expected error for expired token, got nil")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Errorf("ValidateJWT() error = %q, want containing 'expired'", err.Error())
	}
}

func TestValidateJWTBadSignature(t *testing.T) {
	secret := []byte("correct-secret")
	claims := Claims{
		UserID:    1,
		TenantID:  1,
		Role:      RoleViewer,
		Email:     "viewer@example.com",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
		IssuedAt:  time.Now().Unix(),
	}

	token, err := GenerateJWT(claims, secret)
	if err != nil {
		t.Fatalf("GenerateJWT() error = %v", err)
	}

	wrongSecret := []byte("wrong-secret")
	_, err = ValidateJWT(token, wrongSecret)
	if err == nil {
		t.Error("ValidateJWT() expected error for bad signature, got nil")
	}
	if !strings.Contains(err.Error(), "signature") {
		t.Errorf("ValidateJWT() error = %q, want containing 'signature'", err.Error())
	}
}

func TestValidRoles(t *testing.T) {
	roles := ValidRoles()
	if len(roles) != 4 {
		t.Fatalf("ValidRoles() returned %d roles, want 4", len(roles))
	}

	expected := []string{RoleAdmin, RoleAnalyst, RoleAPIOnly, RoleViewer}
	for i, want := range expected {
		if roles[i] != want {
			t.Errorf("ValidRoles()[%d] = %q, want %q", i, roles[i], want)
		}
	}

	// verify sorted
	for i := 1; i < len(roles); i++ {
		if roles[i] < roles[i-1] {
			t.Errorf("ValidRoles() not sorted: %q before %q", roles[i-1], roles[i])
		}
	}
}

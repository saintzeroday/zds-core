package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/auth"
)

func productionPort(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	a := l.Addr().String()
	_ = l.Close()
	return a
}

func TestProductionReadinessScenario(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "runtime")
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	admission := []byte(`{"disposition":"ALLOW","capability":"ZDS Core","owners":[]}`)
	if path := os.Getenv("ZDS_TEST_GRAPH_ADMISSION"); path != "" {
		var e error
		admission, e = os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
	}
	admissionPath := filepath.Join(t.TempDir(), "admission.json")
	if e := os.WriteFile(admissionPath, admission, 0600); e != nil {
		t.Fatal(e)
	}
	command := func(args ...string) error {
		c := newStagingCommand()
		c.SetOut(io.Discard)
		c.SetErr(io.Discard)
		c.SetArgs(args)
		return c.Execute()
	}
	if e := command("init", "--dir", root, "--graph-admission", admissionPath, "--graph-sha256", stagingHash(admission)); e != nil {
		t.Fatal(e)
	}
	ring, e := auth.OpenLocalKeyRing(auth.LocalKeyRingConfig{Directory: filepath.Join(t.TempDir(), "idp-keys"), Lifetime: time.Hour, RotationInterval: 30 * time.Minute, Grace: time.Minute})
	if e != nil {
		if runtime.GOOS != "linux" && strings.Contains(e.Error(), "unsupported") {
			t.Skip("local key ring backend is only implemented on Linux")
		}
		t.Fatal(e)
	}
	defer ring.Close()
	var mu sync.Mutex
	secure := true
	puts := 0
	credential := "synthetic-connector-credential-rotate-me"
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+credential {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path != "/config" {
			w.WriteHeader(404)
			return
		}
		if r.Method == "PUT" {
			b, _ := io.ReadAll(r.Body)
			if string(b) != `{"secure":true}` {
				w.WriteHeader(400)
				return
			}
			secure = true
			puts++
		}
		raw, _ := json.Marshal(map[string]bool{"secure": secure})
		_, _ = w.Write(raw)
	}))
	defer target.Close()
	idp := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/jwks" {
			w.WriteHeader(404)
			return
		}
		keys, e := ring.PublicJWKS()
		if e != nil {
			w.WriteHeader(503)
			return
		}
		_ = json.NewEncoder(w).Encode(keys)
	}))
	idp.TLS = &tls.Config{Certificates: target.TLS.Certificates}
	idp.StartTLS()
	defer idp.Close()
	cert := target.TLS.Certificates[0]
	keyDER, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	for name, data := range map[string][]byte{"trust-ca.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), "server-cert.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), "server-key.pem": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})} {
		if e := stagingWriteBytes(filepath.Join(root, name), data); e != nil {
			t.Fatal(e)
		}
	}
	cfg, e := loadStagingConfig(filepath.Join(root, "staging.json"))
	if e != nil {
		t.Fatal(e)
	}
	cfg.Listen = productionPort(t)
	cfg.Target = strings.TrimPrefix(target.URL, "https://")
	cfg.Hardening = &hardeningConfig{Version: "hardening-local-v1", AdminListen: productionPort(t), HealthListen: productionPort(t), Ingress: []string{"127.0.0.1"}, Issuer: idp.URL, Audience: "zds-hardening", JWKSURL: idp.URL + "/jwks", CredentialRef: "test-config", Subjects: map[string]auth.ExternalPrincipal{}}
	tokens := map[int64]string{}
	mint := func(id int64) {
		p := stagingUsers[id]
		sub := "principal-" + strconv.FormatInt(id, 10)
		cfg.Hardening.Subjects[sub] = auth.ExternalPrincipal{UserID: id, Kind: p.Kind, Role: p.Role}
		now := time.Now().Unix()
		token, e := ring.SignJWT(ctx, auth.ExternalTokenClaims{Subject: sub, Issuer: idp.URL, Audience: cfg.Hardening.Audience, AssertionID: fmt.Sprintf("assertion-%d-%d", id, now), IssuedAt: now, NotBefore: now, ExpiresAt: now + 600, TenantID: 1, Environment: cfg.Environment, Kind: p.Kind, Role: p.Role})
		if e != nil {
			t.Fatal(e)
		}
		tokens[id] = token
		if e := stagingWriteBytes(filepath.Join(root, fmt.Sprintf("principal-%d.jwt", id)), []byte(token)); e != nil {
			t.Fatal(e)
		}
	}
	for id := int64(1); id <= 4; id++ {
		mint(id)
	}
	if e := stagingWrite(filepath.Join(root, "connector-credential.json"), localConnectorCredential{Reference: "test-config", Endpoint: target.URL + "/config", TenantID: 1, Environment: cfg.Environment, ExpiresAt: time.Now().Add(time.Hour), Token: credential}); e != nil {
		t.Fatal(e)
	}
	if e := stagingWrite(filepath.Join(root, "staging.json"), cfg); e != nil {
		t.Fatal(e)
	}
	if _, e := loadStagingConfig(filepath.Join(root, "staging.json")); e != nil {
		t.Fatal("hardened config", e)
	}
	client := target.Client()
	client.Timeout = 25 * time.Second
	request := func(address, path string, id int64, body []byte) (int, []byte) {
		method := "GET"
		if body != nil {
			method = "POST"
		}
		r, e := http.NewRequest(method, "https://"+address+path, bytes.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		if id != 0 {
			r.Header.Set("Authorization", "Bearer "+tokens[id])
		}
		res, e := client.Do(r)
		if e != nil {
			return 0, nil
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
		return res.StatusCode, b
	}
	var runtime *stagingRuntime
	var cancel context.CancelFunc
	var done chan error
	var unlock func()
	stop := func() {
		if cancel == nil {
			return
		}
		cancel()
		if e := <-done; e != nil {
			t.Error(e)
		}
		runtime.close()
		unlock()
		cancel = nil
	}
	defer stop()
	start := func() {
		var e error
		unlock, e = lockStaging(root)
		if e != nil {
			t.Fatal(e)
		}
		runtime, e = newStagingRuntime(root, cfg)
		if e != nil {
			unlock()
			t.Fatal("start", e)
		}
		runCtx, c := context.WithCancel(ctx)
		cancel = c
		done = make(chan error, 1)
		go func() { done <- runtime.serve(runCtx) }()
		for i := 0; i < 100; i++ {
			if status, _ := request(cfg.Hardening.HealthListen, "/readyz", 0, nil); status == 200 {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("readiness deadline")
	}
	start()
	if other, e := lockStaging(root); e == nil {
		other()
		t.Fatal("second owner acquired")
	}
	for _, tc := range []struct {
		name, address, path string
		id                  int64
		body                []byte
		want                int
	}{
		{"anonymous", cfg.Listen, "/api/v1/assets", 0, nil, 401}, {"admin-separated", cfg.Listen, "/api/v1/staging/status", 1, nil, 404}, {"health-separated", cfg.Listen, "/readyz", 0, nil, 404}, {"service-cannot-admin", cfg.Hardening.AdminListen, "/api/v1/staging/status", 2, nil, 401}, {"raw-import-governance", cfg.Listen, "/api/v1/staging/import/staging-nmap", 2, []byte("RAW_IMPORT_MUST_NOT_PERSIST"), 403},
		{"baseline", cfg.Listen, "/api/v1/staging/collect", 2, []byte(`{}`), 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _ := request(tc.address, tc.path, tc.id, tc.body)
			if code != tc.want {
				t.Fatalf("status %d want %d", code, tc.want)
			}
		})
	}
	mu.Lock()
	secure = false
	mu.Unlock()
	if code, b := request(cfg.Listen, "/api/v1/staging/collect", 2, []byte(`{}`)); code != 200 || !bytes.Contains(b, []byte(`"findings":1`)) {
		t.Fatalf("drift status=%d %s", code, b)
	}
	if code, b := request(cfg.Listen, "/api/v1/staging/propose", 3, []byte(`{}`)); code != 200 {
		t.Fatalf("propose %d %s", code, b)
	}
	state, e := loadStagingState(root)
	if e != nil {
		t.Fatal(e)
	}
	execute := fmt.Sprintf("/api/v1/workflows/%d/execute", state.WorkflowID)
	stop()
	start()
	if code, b := request(cfg.Hardening.AdminListen, "/api/v1/staging/approve", 1, []byte(`{}`)); code != 200 {
		t.Fatalf("approve %d %s", code, b)
	}
	if code, b := request(cfg.Hardening.AdminListen, execute, 1, []byte(`{}`)); code != 200 || productionStatus(b) != "completed" {
		t.Fatalf("execute %d %s", code, b)
	}
	if code, b := request(cfg.Hardening.AdminListen, execute, 1, []byte(`{}`)); code != 200 || productionStatus(b) != "failed" {
		t.Fatalf("replay %d %s", code, b)
	}
	mu.Lock()
	if !secure || puts != 1 {
		t.Errorf("actual effect secure=%v puts=%d", secure, puts)
	}
	mu.Unlock()
	if code, _ := request(cfg.Listen, "/api/v1/staging/collect", 2, []byte(`{}`)); code != 200 {
		t.Fatal("final collection", code)
	}
	metadata, e := ring.Metadata()
	if e != nil || len(metadata.Keys) != 1 {
		t.Fatal("key metadata", e)
	}
	revoke, _ := json.Marshal(map[string]any{"kind": "revoke", "id": "key-" + metadata.Keys[0].ID, "disabled": true})
	if code, _ := request(cfg.Hardening.AdminListen, "/api/v1/staging/control", 1, revoke); code != 200 {
		t.Fatal("key revocation", code)
	}
	if code, _ := request(cfg.Hardening.AdminListen, "/api/v1/staging/status", 1, nil); code != 401 {
		t.Fatal("cached revoked key accepted", code)
	}
	if code, _ := request(cfg.Hardening.HealthListen, "/readyz", 0, nil); code != 503 {
		t.Fatal("revoked internal identity still ready", code)
	}
	stop()
	if _, e := ring.Rotate(ctx, true); e != nil {
		t.Fatal(e)
	}
	for id := int64(1); id <= 4; id++ {
		mint(id)
	}
	start()
	stop()
	if e := command("export", "--config", filepath.Join(root, "staging.json")); e != nil {
		t.Fatal("export", e)
	}
	backupKey := make([]byte, 32)
	if _, e := rand.Read(backupKey); e != nil {
		t.Fatal(e)
	}
	keyPath := filepath.Join(t.TempDir(), "backup.key")
	if e := stagingWriteBytes(keyPath, backupKey); e != nil {
		t.Fatal(e)
	}
	archive := filepath.Join(t.TempDir(), "custody.backup")
	if e := command("backup", "--config", filepath.Join(root, "staging.json"), "--key-file", keyPath, "--output", archive); e != nil {
		t.Fatal("backup", e)
	}
	restored := filepath.Join(t.TempDir(), "fresh-offline-instance")
	if e := command("restore-evidence", "--archive", archive, "--key-file", keyPath, "--tenant", "1", "--pins", filepath.Join(root, "trusted-pins.json"), "--dir", restored); e != nil {
		t.Fatal("restore", e)
	}
	if e := command("verify", "--artifact", filepath.Join(restored, "evidence.json"), "--pins", filepath.Join(root, "trusted-pins.json")); e != nil {
		t.Fatal("offline proof", e)
	}
	raw, e := os.ReadFile(filepath.Join(restored, "evidence.json"))
	if e != nil {
		t.Fatal(e)
	}
	for _, secret := range append([]string{credential, string(backupKey), "RAW_IMPORT_MUST_NOT_PERSIST"}, tokens[1], tokens[2], tokens[3], tokens[4]) {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("credential exported")
		}
	}
	if _, e := os.Stat(filepath.Join(restored, "core.sqlite")); !os.IsNotExist(e) {
		t.Fatal("restore gained runtime authority")
	}
}

func productionStatus(raw []byte) string {
	var v struct{ Status string }
	_ = json.Unmarshal(raw, &v)
	return v.Status
}

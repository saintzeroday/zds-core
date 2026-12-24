package cmd

import (
	"strings"
	"testing"
)

func TestResolveBind(t *testing.T) {
	t.Setenv("ZDS_BIND", "")
	if h, src := resolveBind(""); h != "127.0.0.1" || src != "default" {
		t.Errorf("resolveBind(\"\") = %q, %q; want 127.0.0.1, default", h, src)
	}
	t.Setenv("ZDS_BIND", "0.0.0.0")
	if h, src := resolveBind(""); h != "0.0.0.0" || src != "ZDS_BIND" {
		t.Errorf("resolveBind(env) = %q, %q; want 0.0.0.0, ZDS_BIND", h, src)
	}
	if h, src := resolveBind("10.1.2.3"); h != "10.1.2.3" || src != "--bind flag" {
		t.Errorf("resolveBind(flag) = %q, %q; want flag value", h, src)
	}
}

func TestIsLoopbackHost(t *testing.T) {
	tests := map[string]bool{
		"127.0.0.1": true, "::1": true, "[::1]": true, "localhost": true, "127.8.9.10": true,
		"0.0.0.0": false, "::": false, "10.0.0.5": false, "zds.example.com": false,
	}
	for host, want := range tests {
		if got := isLoopbackHost(host); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestServeRejectsNoAuthOnRemoteBind(t *testing.T) {
	t.Setenv("ZDS_API_KEY", "")
	t.Setenv("ZDS_BIND", "")
	f := serveCmd.Flags()
	t.Cleanup(func() {
		f.Set("no-auth", "false")
		f.Set("bind", "")
	})
	if err := f.Set("no-auth", "true"); err != nil {
		t.Fatal(err)
	}
	if err := f.Set("bind", "0.0.0.0"); err != nil {
		t.Fatal(err)
	}
	_, err := buildServerRuntime(serveCmd)
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("buildServerRuntime(--no-auth --bind 0.0.0.0) error = %v, want loopback refusal", err)
	}
}

func TestArgsHaveFlag(t *testing.T) {
	args := []string{"serve", "--bind=0.0.0.0", "-tls"}
	if !argsHaveFlag(args, "bind") || !argsHaveFlag(args, "tls") || argsHaveFlag(args, "port") {
		t.Errorf("argsHaveFlag(%v) gave wrong answers", args)
	}
}

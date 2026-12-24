//go:build linux && !race

package modelrouter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type isolatedProbe struct {
	Address                string `json:"address"`
	HostFixture            string `json:"host_fixture"`
	ParentNetworkNamespace string `json:"parent_network_namespace"`
}

// This is the actual ELF subprocess, invoked only through real bubblewrap.
// It neither loads a language model nor claims to prove model quality.
func TestIsolatedRuntimeChild(t *testing.T) {
	separator := slices.Index(os.Args, "--")
	if separator < 0 || len(os.Args) <= separator+1 {
		return
	}
	mode := os.Args[separator+1]
	var request IsolatedProcessRequest
	if err := json.NewDecoder(io.LimitReader(os.Stdin, isolatedIPCBytes+1)).Decode(&request); err != nil {
		os.Exit(21)
	}
	switch mode {
	case "timeout":
		time.Sleep(5 * time.Second)
		os.Exit(22)
	case "oversized-output":
		fmt.Print(strings.Repeat("x", isolatedIPCBytes+1))
		return
	case "oversized-stderr":
		fmt.Fprint(os.Stderr, strings.Repeat("x", (16<<10)+1))
		return
	case "invalid-response":
		fmt.Print(`{"version":1,"content":"synthetic","usage":{}}`)
		return
	case "probe":
		var probe isolatedProbe
		if request.Version != 1 || request.ModelPath != "/model/weights" || json.Unmarshal([]byte(request.Messages[0].Content), &probe) != nil {
			os.Exit(23)
		}
		if os.Getenv("ZDS_ISOLATION_TEST_SECRET") != "" {
			os.Exit(24)
		}
		for _, key := range []string{"GOMAXPROCS", "OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"} {
			if os.Getenv(key) != "2" {
				os.Exit(25)
			}
		}
		if _, err := os.Stat(probe.HostFixture); !os.IsNotExist(err) {
			os.Exit(26)
		}
		for _, dir := range []string{"/home", "/run"} {
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				os.Exit(27)
			}
		}
		namespace, err := os.Readlink("/proc/self/ns/net")
		if err != nil || namespace == probe.ParentNetworkNamespace {
			os.Exit(28)
		}
		conn, err := net.DialTimeout("tcp", probe.Address, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			os.Exit(29)
		}
		model, err := os.ReadFile(request.ModelPath)
		if err != nil || string(model) != "synthetic-model" {
			os.Exit(30)
		}
		if f, err := os.OpenFile(request.ModelPath, os.O_WRONLY, 0); err == nil {
			f.Close()
			os.Exit(31)
		}
		for _, check := range []struct {
			resource int
			want     uint64
		}{{unix.RLIMIT_CPU, 10}, {unix.RLIMIT_AS, 4 << 30}, {unix.RLIMIT_CORE, 0}, {unix.RLIMIT_NOFILE, 64}, {unix.RLIMIT_NPROC, 128}} {
			var limit unix.Rlimit
			if unix.Getrlimit(check.resource, &limit) != nil || limit.Max != check.want || limit.Cur != check.want {
				os.Exit(32)
			}
		}
		content := "synthetic isolation checks passed"
		zero := 0
		_ = json.NewEncoder(os.Stdout).Encode(IsolatedProcessResponse{Version: 1, Content: &content, StopReason: "stop", Usage: &IsolatedProcessUsage{PromptTokens: &zero, CompletionTokens: &zero, TotalTokens: &zero}})
	default:
		os.Exit(33)
	}
	// Suppress the Go test harness's PASS text on the protocol stdout stream.
	os.Exit(0)
}

func TestIsolatedRuntimeEnforcesNamespaceFilesystemAndLimits(t *testing.T) {
	t.Setenv("ZDS_ISOLATION_TEST_SECRET", "synthetic-secret")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	fixture := filepath.Join(t.TempDir(), "synthetic-host-only")
	if err := os.WriteFile(fixture, []byte("synthetic-host-data"), 0600); err != nil {
		t.Fatal(err)
	}
	namespace, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(isolatedProbe{listener.Addr().String(), fixture, namespace})
	p := isolatedTestProvider(t, "probe")
	resp, err := p.Complete(context.Background(), []Message{{Role: "user", Content: string(payload)}}, CompletionOptions{Model: "synthetic-model"})
	if err != nil {
		t.Fatalf("real isolated fixture failed (no sandbox success is claimed): %v", err)
	}
	if resp.Content != "synthetic isolation checks passed" || !resp.Usage.Reported || resp.Usage.TotalTokens != 0 {
		t.Fatalf("unexpected fixture response: %+v", resp)
	}
}

func TestIsolatedRuntimeRejectsUnboundedOrInvalidIPC(t *testing.T) {
	for _, mode := range []string{"oversized-output", "oversized-stderr", "invalid-response", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			p := isolatedTestProvider(t, mode)
			ctx := context.Background()
			if mode == "timeout" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()
			}
			start := time.Now()
			resp, err := p.Complete(ctx, []Message{{Role: "user", Content: "synthetic"}}, CompletionOptions{})
			if err == nil || resp != nil {
				t.Fatal("unsafe output accepted")
			}
			if mode == "timeout" && (!errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 3*time.Second) {
				t.Fatalf("runtime did not cancel: %v", err)
			}
		})
	}
}

//go:build linux

package cmd

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/backup"
	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/datasec"
	"github.com/saintzeroday/zds-core/store"
)

func productionChildWait() {
	fmt.Fprintln(os.Stdout, "READY")
	var b [1]byte
	_, _ = os.Stdin.Read(b[:])
}

type interruptedProductionAnchor struct{ chain.ProofExporter }

func (a interruptedProductionAnchor) Append(id string, rt chain.RecordType, h [32]byte, org string, ts int64) error {
	if e := a.ProofExporter.Append(id, rt, h, org, ts); e != nil {
		return e
	}
	productionChildWait()
	return nil
}

// Runs only in the disposable child process. Parent terminates after a real
// persistence boundary; this is SIGKILL evidence, not a hardware power-off test.
func TestProductionCrashHelper(t *testing.T) {
	mode := os.Getenv("ZDS_PRODUCTION_CRASH_MODE")
	if mode == "" {
		t.Skip("subprocess helper")
	}
	root := os.Getenv("ZDS_PRODUCTION_CRASH_ROOT")
	switch mode {
	case "owner":
		unlock, e := lockStaging(root)
		if e != nil {
			os.Exit(23)
		}
		defer unlock()
		productionChildWait()
	case "custody":
		cfg, e := loadStagingConfig(filepath.Join(root, "staging.json"))
		if e != nil {
			t.Fatal(e)
		}
		s, e := newStagingRuntime(root, cfg)
		if e != nil {
			t.Fatal(e)
		}
		defer s.close()
		s.cfg.Hardening = &hardeningConfig{}
		s.anchor = interruptedProductionAnchor{s.anchor.(chain.ProofExporter)}
		snapshot, data := recoverySnapshot(t, 100)
		_, e = s.saveObservation(context.Background(), snapshot, data)
		if e != nil {
			t.Fatal(e)
		}
	case "backup":
		now := time.Now()
		data := []byte(`{"synthetic":true}`)
		record, e := datasec.Govern(1, "evidence", data, now)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := backup.SealArchive(backup.Archive{Version: "zds-backup-v1", TenantID: 1, CreatedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(), Entries: []backup.ArchiveEntry{{Name: "evidence.json", Record: record, Data: data}}}, bytes.Repeat([]byte{42}, 32), now)
		if e != nil {
			t.Fatal(e)
		}
		f, e := os.OpenFile(filepath.Join(root, "partial.backup"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write(raw[:len(raw)/2]); e != nil {
			t.Fatal(e)
		}
		if e = f.Sync(); e != nil {
			t.Fatal(e)
		}
		productionChildWait()
	default:
		t.Fatal("unknown crash phase")
	}
}

func productionCrashChild(t *testing.T, root, mode string) (*exec.Cmd, io.WriteCloser) {
	t.Helper()
	c := exec.Command(os.Args[0], "-test.run=^TestProductionCrashHelper$", "-test.timeout=30s")
	c.Env = append(os.Environ(), "ZDS_PRODUCTION_CRASH_MODE="+mode, "ZDS_PRODUCTION_CRASH_ROOT="+root)
	stdout, e := c.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	in, e := c.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	var stderr bytes.Buffer
	c.Stderr = &stderr
	if e = c.Start(); e != nil {
		t.Fatal(e)
	}
	ready := make(chan bool, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if scanner.Text() == "READY" {
				ready <- true
				return
			}
		}
		ready <- false
	}()
	select {
	case ok := <-ready:
		if !ok {
			_ = c.Wait()
			t.Fatal("child did not reach boundary", stderr.String())
		}
	case <-time.After(15 * time.Second):
		_ = c.Process.Kill()
		_ = c.Wait()
		t.Fatal("child deadline")
	}
	t.Cleanup(func() { _ = in.Close(); _ = c.Process.Kill(); _ = c.Wait() })
	return c, in
}

func TestProductionProcessOwnershipAndLoss(t *testing.T) {
	root := t.TempDir()
	owner, _ := productionCrashChild(t, root, "owner")
	follower := exec.Command(os.Args[0], "-test.run=^TestProductionCrashHelper$")
	follower.Env = append(os.Environ(), "ZDS_PRODUCTION_CRASH_MODE=owner", "ZDS_PRODUCTION_CRASH_ROOT="+root)
	if e := follower.Run(); e == nil {
		t.Fatal("follower became owner")
	} else if e, ok := e.(*exec.ExitError); !ok || e.ExitCode() != 23 {
		t.Fatal("unexpected follower exit", e)
	}
	if e := owner.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	_ = owner.Wait()
	replacement, in := productionCrashChild(t, root, "owner")
	_ = in.Close()
	if e := replacement.Wait(); e != nil {
		t.Fatal("replacement failed", e)
	}
}

func TestProductionInterruptedCustodyFailsClosed(t *testing.T) {
	s := initializedRecoveryRuntime(t)
	root, cfg := s.root, s.cfg
	s.close()
	c, _ := productionCrashChild(t, root, "custody")
	if e := c.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	_ = c.Wait()
	if _, e := os.Stat(filepath.Join(root, "custody.pending")); e != nil {
		t.Fatal("missing durable marker", e)
	}
	db, e := store.Open(filepath.Join(root, "core.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	anchor, e := chain.Open(filepath.Join(root, "ledger"))
	if e != nil {
		t.Fatal(e)
	}
	defer anchor.(interface{ Close() error }).Close()
	cfg.Hardening = &hardeningConfig{}
	recovered := &stagingRuntime{root: root, cfg: cfg, db: db, anchor: anchor}
	if recovered.recoveryConsistent() == nil {
		t.Fatal("partial custody accepted")
	}
	if _, _, e := prepareStagingExport(root, cfg, true); e == nil {
		t.Fatal("pending custody exported for backup")
	}
	valid, _, e := anchor.Verify()
	if e != nil || !valid {
		t.Fatal("committed ledger corrupted", e)
	}
}

func TestProductionInterruptedBackupRejected(t *testing.T) {
	root := t.TempDir()
	c, _ := productionCrashChild(t, root, "backup")
	if e := c.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	_ = c.Wait()
	raw, e := os.ReadFile(filepath.Join(root, "partial.backup"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e := backup.OpenArchive(raw, bytes.Repeat([]byte{42}, 32), 1, time.Now()); e == nil {
		t.Fatal("partial backup accepted")
	}
}

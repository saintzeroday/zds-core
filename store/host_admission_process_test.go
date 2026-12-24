//go:build linux || darwin

package store

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The child opens only generated SQLite and lock files, never a runtime backend.
func TestHostAdmissionProcessHelper(t *testing.T) {
	index := -1
	for i, a := range os.Args {
		if a == "--host-helper" {
			index = i
			break
		}
	}
	if index < 0 {
		return
	}
	args := os.Args[index+1:]
	if len(args) != 3 {
		t.Fatal("helper arguments")
	}
	db, err := Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	h, err := db.NewHostAdmission(context.Background(), HostAdmissionPolicy{HostID: "synthetic-host", AuthorityID: "synthetic-authority", LockDirectory: args[1], Capacity: oneHostCapacity()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	fmt.Println("ready")
	var gate [1]byte
	if _, err := os.Stdin.Read(gate[:]); err != nil {
		t.Fatal(err)
	}
	r, err := h.Reserve(context.Background(), hostTask())
	if errors.Is(err, execution.ErrCapacity) {
		fmt.Println("denied")
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if args[2] == "bound" || args[2] == "creating" {
		if err := r.BindEnvironment(context.Background(), execution.ExecutionEnvironment{ID: "generated-env", Backend: "synthetic", Image: "fixture"}); err != nil {
			t.Fatal(err)
		}
	}
	if args[2] == "bound" {
		if err := r.ConfirmEnvironment(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := h.Reservations(context.Background())
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	fmt.Println("won " + rows[0].ID)
	if _, err := os.Stdin.Read(gate[:]); err != nil {
		t.Fatal(err)
	}
	if err := r.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.Close()
}

type hostChild struct {
	cmd    *exec.Cmd
	input  io.WriteCloser
	lines  chan string
	errors chan error
}

func startHostChild(t *testing.T, path, lock, mode string) *hostChild {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestHostAdmissionProcessHelper$", "--", "--host-helper", path, lock, mode)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	child := &hostChild{cmd: cmd, input: input, lines: make(chan string, 8), errors: make(chan error, 1)}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		s := bufio.NewScanner(out)
		for s.Scan() {
			child.lines <- s.Text()
		}
		child.errors <- s.Err()
	}()
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	if got := child.line(t); got != "ready" {
		t.Fatal(got)
	}
	return child
}
func (c *hostChild) line(t *testing.T) string {
	t.Helper()
	select {
	case line := <-c.lines:
		return line
	case err := <-c.errors:
		// EOF can arrive with a final protocol line already buffered.
		select {
		case line := <-c.lines:
			return line
		default:
		}
		t.Fatalf("child ended: %v", err)
	case <-time.After(4 * time.Second):
		t.Fatal("child timeout")
	}
	return ""
}
func (c *hostChild) gate(t *testing.T) {
	t.Helper()
	if _, err := c.input.Write([]byte{'x'}); err != nil {
		t.Fatal(err)
	}
}
func TestHostAdmissionCrossProcessRace(t *testing.T) {
	_, h, path := hostFixture(t, oneHostCapacity(), 0)
	a := startHostChild(t, path, h.policy.LockDirectory, "normal")
	b := startHostChild(t, path, h.policy.LockDirectory, "normal")
	a.gate(t)
	b.gate(t)
	ra, rb := a.line(t), b.line(t)
	if strings.HasPrefix(ra, "won ") == strings.HasPrefix(rb, "won ") {
		t.Fatalf("a=%s b=%s", ra, rb)
	}
	if len(hostRows(t, h)) != 1 {
		t.Fatal("non-atomic cross-process admission")
	}
	winner, loser := a, b
	if strings.HasPrefix(rb, "won ") {
		winner, loser = b, a
	}
	if err := loser.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Reserve(context.Background(), hostTask()); !errors.Is(err, execution.ErrCapacity) {
		t.Fatal(err)
	}
	winner.gate(t)
	if err := winner.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if len(hostRows(t, h)) != 0 {
		t.Fatal("reservation leaked")
	}
}
func TestHostAdmissionProcessCrash(t *testing.T) {
	for _, mode := range []string{"unbound", "creating", "bound"} {
		t.Run(mode, func(t *testing.T) {
			_, h, path := hostFixture(t, oneHostCapacity(), 0)
			child := startHostChild(t, path, h.policy.LockDirectory, mode)
			child.gate(t)
			line := child.line(t)
			if !strings.HasPrefix(line, "won ") {
				t.Fatal(line)
			}
			id := strings.TrimPrefix(line, "won ")
			if err := h.Reconcile(context.Background(), id, nil); !errors.Is(err, ErrReservationOwned) {
				t.Fatal(err)
			}
			if err := child.cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err := child.cmd.Wait(); err == nil {
				t.Fatal("kill unexpectedly clean")
			}
			if len(hostRows(t, h)) != 1 {
				t.Fatal("crash released capacity")
			}
			err := h.Reconcile(context.Background(), id, nil)
			if mode == "bound" {
				if !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal(err)
				}
				if len(hostRows(t, h)) != 1 {
					t.Fatal("bound crash reclaimed without proof")
				}
				err = h.Reconcile(context.Background(), id, hostReconcilerFunc(func(_ context.Context, r HostReservation) error {
					if r.Environment.ID != "generated-env" {
						return errors.New("wrong identity")
					}
					return nil
				}))
			}
			if mode == "creating" {
				if !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal(err)
				}
				called := false
				err = h.Reconcile(context.Background(), id, hostReconcilerFunc(func(context.Context, HostReservation) error { called = true; return nil }))
				if !errors.Is(err, ErrRecoveryRequired) || called || len(hostRows(t, h)) != 1 {
					t.Fatalf("uncertain create recovered: err=%v called=%v", err, called)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(hostRows(t, h)) != 0 {
				t.Fatal("recovery did not reclaim")
			}
		})
	}
}

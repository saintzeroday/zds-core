package store

import (
	"reflect"
	"testing"

	"github.com/saintzeroday/zds-core/pkg/execution"
)

func TestSyntheticRejectsLossyJSONAuthority(t *testing.T) {
	s := setupSynthetic(t, true, 4)
	bad := string([]byte{0xff})
	for name, mutate := range map[string]func(*SyntheticRequest){
		"command":        func(r *SyntheticRequest) { r.Task.Command.Argv = []string{"true", bad} },
		"prompt":         func(r *SyntheticRequest) { r.Task.Prompt = bad },
		"target":         func(r *SyntheticRequest) { r.Action.Target = bad },
		"action command": func(r *SyntheticRequest) { r.Action.Command.Argv = []string{"true", bad} },
		"map key":        func(r *SyntheticRequest) { r.Task.Inputs[bad] = []byte("fixture") },
		"validation":     func(r *SyntheticRequest) { r.Task.Validation[0].Command.Argv = []string{"true", bad} },
	} {
		t.Run(name, func(t *testing.T) {
			r := cloneSynthetic(s.req)
			r.ApprovalID = "encoding-approval"
			mutate(&r)
			before := snapshotSynthetic(t, s.db)
			calls := []func() (SyntheticResult, error){
				func() (SyntheticResult, error) { return s.p.Issue(syntheticContext, s.grant, r.Task, r.Action) },
				func() (SyntheticResult, error) { return s.reviewer.Approve(syntheticContext, r, s.grant.ExpiresAt) },
				func() (SyntheticResult, error) { return s.agent.Reserve(syntheticContext, r) },
				func() (SyntheticResult, error) { return s.agent.Settle(syntheticContext, "encoding-settle", r, 1) },
				func() (SyntheticResult, error) { return s.agent.Release(syntheticContext, "encoding-release", r) },
			}
			for i, call := range calls {
				if got, err := call(); err == nil || got != (SyntheticResult{}) {
					t.Fatalf("lossy payload %d returned %+v %v", i, got, err)
				}
			}
			if after := snapshotSynthetic(t, s.db); !reflect.DeepEqual(before, after) {
				t.Fatal("invalid text mutated state or idempotency records")
			}
		})
	}
	for _, policy := range []bool{false, true} {
		f := s.f
		if policy {
			f.Policy.Backend = bad
		} else {
			f.Action.Target = bad
		}
		p, r, a, err := s.db.NewSyntheticAuthority(f)
		if err == nil || p != nil || r != nil || a != nil {
			t.Fatal("lossy trusted fixture accepted")
		}
	}
}

func TestSyntheticExactEncodingKeepsUnicodeAndBinary(t *testing.T) {
	s := setupSynthetic(t, true, 4)
	g := s.grant
	g.ID = "unicode-grant"
	r := s.req
	r.GrantID = g.ID
	r.ApprovalID = "unicode-approval"
	r.Task.Prompt = "valid replacement rune: \ufffd; literal escape: \\ufffd; 日本語"
	r.Task.Command.Argv = []string{"true", "\ufffd", "\\ufffd"}
	r.Task.Inputs = map[string][]byte{"fixture.bin": {0xff, 0xfe, 0x80, 0x00}}
	allowSynthetic(t)(s.p.Issue(syntheticContext, g, r.Task, r.Action))
	allowSynthetic(t)(s.reviewer.Approve(syntheticContext, r, s.grant.ExpiresAt))
	allowSynthetic(t)(s.agent.Reserve(syntheticContext, r))
	allowSynthetic(t)(s.agent.Settle(syntheticContext, "unicode-settle", r, 1))
	balanceSynthetic(t, s, 1, 0)
	if guardian, err := execution.NewGuardian(s.f.Policy); err != nil || guardian.Decide(s.action).Outcome != execution.RequireHuman {
		t.Fatal("ordinary human denial changed")
	}
}

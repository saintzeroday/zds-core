package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
	"github.com/saintzeroday/zds-core/pkg/repair"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

func readRepairJSON(filename string, max int64, v any) error {
	fi, err := os.Lstat(filename)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() > max {
		return fmt.Errorf("repair input must be a bounded regular file")
	}
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()
	return execution.Decode(io.LimitReader(f, max+1), v)
}

func newRepairCommand() *cobra.Command {
	var state, tenant, id, spec, proposal, runtimeDir, out, config, provider string
	var live bool
	c := &cobra.Command{Use: "repair", Short: "Keep, check and resume bounded source-repair attempts", Args: cobra.NoArgs}
	c.PersistentFlags().StringVar(&state, "state-db", "", "explicit Core database path for repair state")
	c.PersistentFlags().StringVar(&tenant, "tenant", "default", "trusted tenant slug")
	c.PersistentFlags().StringVar(&id, "run-id", "", "repair run identifier")
	c.PersistentFlags().StringVar(&spec, "spec", "", "trusted repair contract JSON")
	c.PersistentFlags().StringVar(&proposal, "proposal", "", "proposed file changes JSON")
	c.PersistentFlags().StringVar(&runtimeDir, "runtime-dir", "", "private rootless runtime with approved image preloaded")
	c.PersistentFlags().StringVar(&out, "out", "", "exclusive output file for reviewed candidate export")
	c.PersistentFlags().StringVar(&config, "model-config", "", "trusted Core model configuration")
	c.PersistentFlags().StringVar(&provider, "provider", "", "one approved Core provider")
	c.PersistentFlags().BoolVar(&live, "live", false, "explicitly permit model requests for ask/run")
	_ = c.MarkPersistentFlagRequired("state-db")
	for _, action := range []string{"init", "status", "next", "submit", "verify", "pause", "resume", "export", "ask", "run"} {
		action := action
		sub := &cobra.Command{Use: action, Short: "Repair: " + action, Args: cobra.NoArgs}
		sub.RunE = func(cmd *cobra.Command, _ []string) error {
			if state == "" {
				return fmt.Errorf("explicit repair state database required")
			}
			if action != "init" && id == "" {
				return fmt.Errorf("run-id required")
			}
			if (action == "ask" || action == "run") && (!live || config == "" || provider == "") {
				return fmt.Errorf("ask/run require explicit live mode, provider and trusted configuration")
			}
			db, err := store.Open(state)
			if err != nil {
				return err
			}
			defer db.Close()
			tid, err := db.TenantIDBySlug(tenant)
			if err != nil {
				return err
			}
			engine := &repair.Engine{Store: db}
			ctx := cmd.Context()
			var r *model.RepairRun
			if action == "init" {
				var contract model.RepairContract
				if err = readRepairJSON(spec, 1<<20, &contract); err != nil {
					return err
				}
				if contract.TenantID != tid {
					return fmt.Errorf("repair contract tenant mismatch")
				}
				r, err = engine.Create(ctx, contract)
			} else {
				r, err = engine.Status(ctx, tid, id)
				if err != nil {
					return err
				}
				if action == "verify" || action == "run" {
					backend, e := execution.NewLocalContainerBackend(runtimeDir)
					if e != nil {
						return e
					}
					evidenceDir := state + ".repair-evidence"
					if e = os.Mkdir(evidenceDir, 0700); e != nil && !os.IsExist(e) {
						return e
					}
					fi, e := os.Lstat(evidenceDir)
					if e != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
						return fmt.Errorf("repair evidence directory must be private")
					}
					dir, e := os.MkdirTemp(evidenceDir, "verification-")
					if e != nil {
						return e
					}
					journal, e := execution.NewJournal(filepath.Join(dir, "events.jsonl"))
					if e != nil {
						return e
					}
					defer journal.Close()
					engine.Evaluator = &repair.JSONEvaluator{Backend: backend, Recorder: journal}
				}
				switch action {
				case "status":
				case "next":
					r, err = engine.Next(ctx, tid, id)
				case "submit":
					var p model.RepairProposal
					if err = readRepairJSON(proposal, 256<<10, &p); err == nil {
						r, err = engine.Submit(ctx, tid, id, p)
					}
				case "verify":
					r, err = engine.Verify(ctx, tid, id)
				case "pause":
					err = engine.Pause(ctx, tid, id)
					if err == nil {
						r, err = engine.Status(ctx, tid, id)
					}
				case "resume":
					r, err = engine.Resume(ctx, tid, id)
				case "export":
					if r.Status != "awaiting_review" || out == "" {
						return fmt.Errorf("export requires a checked candidate and an exclusive output path")
					}
					f, e := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
					if e != nil {
						return e
					}
					e = json.NewEncoder(f).Encode(map[string]any{"run_id": id, "approval": "pending", "candidate_sha256": repair.Hash(r.Candidate), "changes": repair.Diff(r), "files": r.Candidate})
					closeErr := f.Close()
					if e != nil {
						return e
					}
					if closeErr != nil {
						return closeErr
					}
				case "ask", "run":
					var p *repair.RouterProposer
					ctx, p, err = repairModel(ctx, db, r, config, provider)
					if err == nil {
						if action == "ask" {
							r, err = engine.Propose(ctx, tid, id, p)
						} else {
							r, err = engine.Run(ctx, tid, id, p)
						}
					}
				}
			}
			if r != nil {
				result := map[string]any{"run_id": r.Contract.ID, "status": r.Status, "pause_requested": r.PauseRequested, "attempts": len(r.Attempts), "candidate_sha256": repair.Hash(r.Candidate), "approval": "not_granted"}
				if action == "next" && r.Status == "awaiting_proposal" {
					result["request"] = r.Attempts[len(r.Attempts)-1].Request
					result["schema"] = repair.ProposalSchema
				}
				if e := json.NewEncoder(cmd.OutOrStdout()).Encode(result); e != nil {
					return e
				}
			}
			return err
		}
		c.AddCommand(sub)
	}
	return c
}

func repairModel(ctx context.Context, db *store.DB, r *model.RepairRun, filename, name string) (context.Context, *repair.RouterProposer, error) {
	var cfg modelrouter.Config
	if err := readRepairJSON(filename, 65536, &cfg); err != nil {
		return ctx, nil, err
	}
	ctx, err := modelrouter.WithClassification(ctx, modelrouter.Classification(r.Contract.Classification), cfg.ClassificationPolicy)
	if err != nil || !modelrouter.ProviderAllowed(ctx, name) {
		return ctx, nil, fmt.Errorf("repair provider denied by policy")
	}
	pc, ok := cfg.Providers[name]
	if !ok || !pc.Enabled || pc.DefaultModel == "" {
		return ctx, nil, fmt.Errorf("approved model required")
	}
	var p modelrouter.Provider
	// Reuse Core adapters. Policy validation precedes any credential lookup.
	switch name {
	case "codex-cli":
		p, err = modelrouter.NewCodexCLIProvider(pc.CLIExecutable, pc.DefaultModel)
	case "claude-cli":
		p, err = modelrouter.NewClaudeCLIProvider(pc.CLIExecutable, pc.DefaultModel)
	case "ollama":
		p = modelrouter.NewOllamaProvider(pc.BaseURL, []string{pc.DefaultModel})
	case "openai", "anthropic", "gemini":
		key := pc.APIKey()
		if key == "" {
			return ctx, nil, fmt.Errorf("provider credential unavailable")
		}
		switch name {
		case "openai":
			p = modelrouter.NewOpenAIProvider(key)
		case "anthropic":
			p = modelrouter.NewAnthropicProvider(key)
		case "gemini":
			p, err = modelrouter.NewGeminiProvider(ctx, key)
		}
	default:
		return ctx, nil, fmt.Errorf("unsupported repair provider")
	}
	if err != nil {
		return ctx, nil, fmt.Errorf("repair provider setup failed")
	}
	rec, err := db.NewInferenceRecorder(r.Contract.TenantID)
	if err != nil {
		return ctx, nil, err
	}
	router := modelrouter.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
	router.RegisterProvider(p)
	router.SetInferenceRecorder(rec)
	if err = router.SetRateCards(cfg.Rates); err != nil {
		return ctx, nil, err
	}
	ctx = modelrouter.WithProviderAllowlist(ctx, []string{name})
	ctx = modelrouter.WithInferenceMetadata(ctx, modelrouter.InferenceMetadata{TenantID: strconv.FormatInt(r.Contract.TenantID, 10), TraceID: r.Contract.ID})
	return ctx, &repair.RouterProposer{Router: router, Model: pc.DefaultModel}, nil
}
func init() { rootCmd.AddCommand(newRepairCommand()) }

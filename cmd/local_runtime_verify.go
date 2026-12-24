package cmd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/connector/localconfig"
	"github.com/saintzeroday/zds-core/internal/strictjson"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/assessment"
	"github.com/saintzeroday/zds-core/pkg/egress"
	"github.com/saintzeroday/zds-core/pkg/operator"
	"github.com/saintzeroday/zds-core/pkg/proof"
	"github.com/spf13/cobra"
)

type localObservationPin struct {
	Expectations assessment.Expectations
	Key          ed25519.PublicKey
}
type localScenarioPins struct {
	ScenarioSHA256       [32]byte
	Version              string
	GraphAdmissionSHA256 string
	Remediation          proof.Expectations
	Observations         []localObservationPin
}

// Called only by the trusted host after its own newly created local anchors.
// Consumers must retain these pins separately from untrusted receipt transport.
func localPins(r *localScenarioResult) localScenarioPins {
	raw, _ := json.Marshal(r)
	p := localScenarioPins{ScenarioSHA256: sha256.Sum256(raw), Version: r.Version, GraphAdmissionSHA256: r.GraphAdmissionSHA256, Remediation: r.Remediation.Expectations}
	before := []assessment.Snapshot{r.Baseline.Snapshot, r.Baseline.Snapshot, r.Changed.Snapshot}
	after := []assessment.Snapshot{r.Baseline.Snapshot, r.Changed.Snapshot, r.Final.Snapshot}
	receipts := []*chain.PortableProof{r.BaselineReceipt, r.DriftReceipt, r.FinalReceipt}
	for i := range before {
		bid, _ := assessment.SnapshotID(before[i])
		cid, _ := assessment.SnapshotID(after[i])
		p.Observations = append(p.Observations, localObservationPin{assessment.Expectations{TenantID: 1, Source: localconfig.Source, BaselineID: bid, SnapshotID: cid}, bytes.Clone(receipts[i].Block.SignerPubKey[:])})
	}
	return p
}

func verifyLocalScenario(r *localScenarioResult, p localScenarioPins) error {
	fail := errors.New("local scenario evidence rejected")
	raw, err := json.Marshal(r)
	if err != nil || sha256.Sum256(raw) != p.ScenarioSHA256 {
		return fail
	}
	if r == nil || r.Version != "local-runtime-scenario-v1" || p.Version != r.Version || len(p.GraphAdmissionSHA256) != 64 || r.GraphAdmissionSHA256 != p.GraphAdmissionSHA256 || r.Baseline == nil || r.Changed == nil || r.Final == nil || r.Remediation == nil || len(p.Observations) != 3 || r.Writes != 1 || !r.ReplayDenied || r.FinalFindingState != model.StateRemediated || r.FindingID != p.Remediation.Finding.FindingID {
		return fail
	}
	if err := operator.VerifyLocalRemediationBundle(r.Remediation, p.Remediation); err != nil {
		return err
	}
	// The actual Authority request retained in the proposal binds Graph admission.
	var proposal struct {
		Task struct {
			Prompt string `json:"prompt"`
		}
	}
	if json.Unmarshal(r.Remediation.Proposal, &proposal) != nil || proposal.Task.Prompt != "graph-admission-sha256:"+p.GraphAdmissionSHA256 {
		return fail
	}
	for i, o := range []*localconfig.Observation{r.Baseline, r.Changed, r.Final} {
		cfg, err := egress.DecodeLoopbackConfig(o.Data)
		if err != nil || cfg.Secure != (i != 1) {
			return fail
		}
		digest := sha256.Sum256(o.Data)
		if o.SHA256 != hex.EncodeToString(digest[:]) || o.Snapshot.Provenance != "authorized loopback GET; sha256:"+o.SHA256 {
			return fail
		}
	}
	if len(r.Baseline.Snapshot.Findings) != 0 || len(r.Changed.Snapshot.Findings) != 1 || len(r.Final.Snapshot.Findings) != 0 {
		return fail
	}
	// Assessment canonicalizes time offsets. Preserve Proof's exact original
	// finding snapshot, then independently apply that existing normalization.
	reconstructed := r.Changed.Snapshot
	reconstructed.Findings = []model.Finding{r.Remediation.Finding}
	canonical, err := assessment.Baseline(reconstructed)
	expected, expectedErr := assessment.Baseline(r.Changed.Snapshot)
	canonicalRaw, _ := json.Marshal(canonical)
	expectedRaw, _ := json.Marshal(expected)
	if err != nil || expectedErr != nil || !bytes.Equal(canonicalRaw, expectedRaw) {
		return errors.New("local scenario finding snapshot binding mismatch")
	}
	drift, err := assessment.Compare(r.Baseline.Snapshot, r.Changed.Snapshot)
	if err != nil || !reflect.DeepEqual(drift, r.Drift) {
		return fail
	}
	finalDrift, err := assessment.Compare(r.Changed.Snapshot, r.Final.Snapshot)
	if err != nil || !reflect.DeepEqual(finalDrift, r.FinalDrift) {
		return fail
	}
	before := []assessment.Snapshot{r.Baseline.Snapshot, r.Baseline.Snapshot, r.Changed.Snapshot}
	after := []*assessment.Snapshot{nil, &r.Changed.Snapshot, &r.Final.Snapshot}
	receipts := []*chain.PortableProof{r.BaselineReceipt, r.DriftReceipt, r.FinalReceipt}
	for i := range before {
		raw, err := assessment.ObservationBytes(before[i], after[i])
		if err != nil {
			return err
		}
		if err = assessment.VerifyObservationProof(raw, receipts[i], p.Observations[i].Expectations, p.Observations[i].Key); err != nil {
			return err
		}
	}
	return nil
}

func init() { rootCmd.AddCommand(newLocalRuntimeVerifyCommand()) }

func newLocalRuntimeVerifyCommand() *cobra.Command {
	c := &cobra.Command{Use: "local-runtime-verify", Short: "Verify retained local scenario evidence with separate trusted pins", Args: cobra.NoArgs, SilenceUsage: true, SilenceErrors: true}
	c.Flags().String("scenario", "", "scenario JSON (offline, untrusted transport)")
	c.Flags().String("pins", "", "separately retained trusted host pins")
	expected := c.Flags().String("completion-for", "", "emit v1 completion for this independently retained current scenario SHA-256")
	c.RunE = func(c *cobra.Command, _ []string) error {
		read := func(flag string, v any) error {
			path, _ := c.Flags().GetString(flag)
			file, err := regularNetworkFile(path)
			if err != nil {
				return err
			}
			defer file.Close()
			raw, err := io.ReadAll(io.LimitReader(file, (8<<20)+1))
			if err != nil || len(raw) > 8<<20 {
				return errors.New("scenario evidence exceeds bounds")
			}
			if err := strictjson.Validate(raw); err != nil {
				return errors.New("ambiguous or invalid scenario evidence")
			}
			if flag == "scenario" && c.Flags().Changed("completion-for") {
				digest := sha256.Sum256(raw)
				if hex.EncodeToString(digest[:]) != *expected {
					return errors.New("current expected scenario digest mismatch")
				}
			}
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if err = decoder.Decode(v); err != nil {
				return err
			}
			var extra any
			if decoder.Decode(&extra) != io.EOF {
				return errors.New("invalid scenario evidence encoding")
			}
			return nil
		}
		var result localScenarioResult
		var pins localScenarioPins
		if err := read("scenario", &result); err != nil {
			return err
		}
		if err := read("pins", &pins); err != nil {
			return err
		}
		if err := verifyLocalScenario(&result, pins); err != nil {
			return err
		}
		if c.Flags().Changed("completion-for") {
			if hex.EncodeToString(pins.ScenarioSHA256[:]) != *expected {
				return errors.New("trusted pins do not identify current scenario")
			}
			return json.NewEncoder(c.OutOrStdout()).Encode(map[string]any{
				"version": 1, "scope": "disposable_local_configuration", "subject_id": pins.Remediation.RecordID,
				"execution": "completed", "evidence_verification": "verified", "authorization": "no_grant",
				"consumer_acceptance": "not_asserted", "evidence_sha256": *expected, "oracle_version": pins.Version,
				"verifier_id": pins.Remediation.VerifierID, "tenant_id": pins.Remediation.Finding.TenantID,
				"graph_admission_sha256": pins.GraphAdmissionSHA256,
			})
		}
		return json.NewEncoder(c.OutOrStdout()).Encode(map[string]any{"verified": true, "scope": "disposable_local_configuration", "production_ready": false})
	}
	return c
}

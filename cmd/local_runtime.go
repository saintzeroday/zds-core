package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/api"
	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/connector/localconfig"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/assessment"
	"github.com/saintzeroday/zds-core/pkg/egress"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
	"github.com/saintzeroday/zds-core/pkg/operator"
	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/workflow"
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(newLocalRuntimeCommand()) }

func newLocalRuntimeCommand() *cobra.Command {
	c := &cobra.Command{Use: "local-runtime", Short: "Run one disposable local configuration scenario", Args: cobra.NoArgs, SilenceUsage: true, SilenceErrors: true}
	c.Flags().String("workspace", "", "existing empty private disposable workspace")
	c.Flags().String("graph-admission", "", "fresh trusted parent Graph admission file")
	c.Flags().String("graph-sha256", "", "independently supplied admission file hash")
	c.RunE = func(c *cobra.Command, _ []string) error {
		root, _ := c.Flags().GetString("workspace")
		path, _ := c.Flags().GetString("graph-admission")
		pin, _ := c.Flags().GetString("graph-sha256")
		file, err := regularNetworkFile(path)
		if err != nil {
			return err
		}
		defer file.Close()
		raw, err := io.ReadAll(io.LimitReader(file, 65537))
		if err != nil || len(raw) > 65536 {
			return execution.ErrDenied
		}
		hash := sha256.Sum256(raw)
		var admission struct {
			Disposition string `json:"disposition"`
			Capability  string `json:"capability"`
			Owners      []any  `json:"owners"`
		}
		if json.Unmarshal(raw, &admission) != nil || admission.Disposition != "ALLOW" || admission.Capability != "ZDS Core" || len(admission.Owners) != 0 || hex.EncodeToString(hash[:]) != pin {
			return execution.ErrDenied
		}
		result, err := runLocalRuntimeScenario(c.Context(), root, pin)
		if err != nil {
			return err
		}
		return json.NewEncoder(c.OutOrStdout()).Encode(result)
	}
	return c
}

type localScenarioResult struct {
	Version                                     string `json:"version"`
	GraphAdmissionSHA256                        string `json:"graph_admission_sha256"`
	FindingID                                   int64  `json:"finding_id"`
	FinalFindingState                           string `json:"final_finding_state"`
	Writes                                      int    `json:"writes"`
	ReplayDenied                                bool   `json:"replay_denied"`
	Baseline, Changed, Final                    *localconfig.Observation
	Drift, FinalDrift                           assessment.Drift
	BaselineReceipt, DriftReceipt, FinalReceipt *chain.PortableProof
	Remediation                                 *operator.LocalRemediationBundle
}

func localScenarioServer(handler http.Handler) (string, func(), error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	return "http://" + listener.Addr().String(), func() { _ = server.Close(); <-done }, nil
}

func waitLocalObservation(ctx context.Context, previous int64) error {
	wait := time.Until(time.Unix(previous+1, 0))
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func runLocalRuntimeScenario(ctx context.Context, root, admissionSHA string) (*localScenarioResult, error) {
	info, err := os.Lstat(root)
	resolved, re := filepath.EvalSymlinks(root)
	if err != nil || re != nil || !filepath.IsAbs(root) || resolved != root || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, execution.ErrDenied
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		return nil, execution.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for _, name := range []string{"evidence", "ledger"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			return nil, err
		}
	}
	db, err := store.Open(filepath.Join(root, "scenario.sqlite"))
	if err != nil {
		return nil, err
	}
	defer db.Close()
	anchor, err := chain.Open(filepath.Join(root, "ledger"))
	if err != nil {
		return nil, err
	}
	defer anchor.(interface{ Close() error }).Close()
	configPath := filepath.Join(root, "config.json")
	secure, _, _ := egress.PrepareLoopbackConfig(modelrouter.ClassificationPublic, true, "")
	insecure, _, _ := egress.PrepareLoopbackConfig(modelrouter.ClassificationPublic, false, "")
	if err := os.WriteFile(configPath, secure, 0600); err != nil {
		return nil, err
	}
	var targetMu sync.Mutex
	writes := 0
	target, stopTarget, err := localScenarioServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetMu.Lock()
		defer targetMu.Unlock()
		if r.URL.Path != "/config" {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodPut:
			raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
			if err != nil || !bytes.Equal(raw, secure) {
				http.Error(w, "denied", http.StatusBadRequest)
				return
			}
			if err := os.WriteFile(configPath, raw, 0600); err != nil {
				http.Error(w, "failed", http.StatusInternalServerError)
				return
			}
			writes++
		case http.MethodGet:
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		raw, err := os.ReadFile(configPath)
		if err != nil {
			http.Error(w, "failed", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	if err != nil {
		return nil, err
	}
	defer stopTarget()
	backend, err := execution.NewLoopbackHTTPBackend(target+"/config", operator.LocalAuditRecorder{DB: db})
	if err != nil {
		return nil, err
	}
	assetID, err := db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: "127.0.0.1", Hostname: "disposable-config-fixture", AssetType: "server", FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC()})
	if err != nil {
		return nil, err
	}
	collector, err := localconfig.New(db, backend, 1, assetID, "local-scenario", true)
	if err != nil {
		return nil, err
	}
	baseline, err := collector.Collect(ctx)
	if err != nil {
		return nil, err
	}
	custody := func(a assessment.Snapshot, b *assessment.Snapshot) (*chain.PortableProof, error) {
		raw, err := assessment.ObservationBytes(a, b)
		if err != nil {
			return nil, err
		}
		bid, _ := assessment.SnapshotID(a)
		current := a
		if b != nil {
			current = *b
		}
		cid, _ := assessment.SnapshotID(current)
		expect := assessment.Expectations{TenantID: 1, Source: localconfig.Source, BaselineID: bid, SnapshotID: cid}
		receipt, err := assessment.AnchorObservation(raw, expect, anchor)
		if err != nil {
			return nil, err
		}
		return receipt, assessment.VerifyObservationProof(raw, receipt, expect, receipt.Block.SignerPubKey[:])
	}
	baseReceipt, err := custody(baseline.Snapshot, nil)
	if err != nil {
		return nil, err
	}
	if err = waitLocalObservation(ctx, baseline.Snapshot.ObservedAt); err != nil {
		return nil, err
	}
	targetMu.Lock()
	err = os.WriteFile(configPath, insecure, 0600)
	targetMu.Unlock()
	if err != nil {
		return nil, err
	}
	changed, err := collector.Collect(ctx)
	if err != nil {
		return nil, err
	}
	if len(changed.Snapshot.Findings) != 1 {
		return nil, errors.New("scenario finding not collected")
	}
	drift, err := assessment.Compare(baseline.Snapshot, changed.Snapshot)
	if err != nil {
		return nil, err
	}
	driftReceipt, err := custody(baseline.Snapshot, &changed.Snapshot)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	task := "local-scenario-remediation"
	host, err := operator.NewLocalRemediationHost(db, operator.LocalRemediationConfig{GraphAdmissionSHA256: admissionSHA, TenantID: 1, FindingID: changed.Snapshot.Findings[0].ID, TaskID: task, EvidenceDir: filepath.Join(root, "evidence"), NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute), Allow: true, RequireApproval: true, Classification: modelrouter.ClassificationPublic}, backend, anchor)
	if err != nil {
		return nil, err
	}
	if err = host.Propose(ctx); err != nil {
		return nil, err
	}
	if _, err = host.Run(ctx); !errors.Is(err, execution.ErrApprovalRequired) {
		return nil, errors.New("scenario approval gate failed")
	}
	if err = host.Approve(ctx, "local-reviewer"); err != nil {
		return nil, err
	}
	workflowID, err := host.CreateWorkflow()
	if err != nil {
		return nil, err
	}
	keyBytes := make([]byte, 32)
	if _, err = rand.Read(keyBytes); err != nil {
		return nil, err
	}
	key := hex.EncodeToString(keyBytes)
	server := api.NewServer(db, api.WithAPIKey(key), api.WithLocalRemediationWorkflow(1, workflowID, host))
	defer server.Shutdown(context.Background())
	apiURL, stopAPI, err := localScenarioServer(server)
	if err != nil {
		return nil, err
	}
	defer stopAPI()
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return execution.ErrDenied }}
	call := func(auth bool) (int, *workflow.Execution, error) {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/api/v1/workflows/%d/execute", apiURL, workflowID), bytes.NewBufferString(`{"event":"manual"}`))
		if err != nil {
			return 0, nil, err
		}
		if auth {
			request.Header.Set("X-API-Key", key)
		}
		response, err := client.Do(request)
		if err != nil {
			return 0, nil, err
		}
		defer response.Body.Close()
		if response.StatusCode != 200 {
			return response.StatusCode, nil, nil
		}
		var result workflow.Execution
		err = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result)
		return response.StatusCode, &result, err
	}
	if status, _, err := call(false); err != nil || status != http.StatusUnauthorized {
		return nil, errors.New("scenario authentication gate failed")
	}
	_, run, err := call(true)
	if err != nil {
		return nil, err
	}
	if run == nil || run.Status != "completed" {
		return nil, errors.New("scenario workflow did not complete")
	}
	_, replay, err := call(true)
	if err != nil {
		return nil, err
	}
	if replay == nil || replay.Status != "failed" {
		return nil, errors.New("scenario replay not denied")
	}
	name := sha256.Sum256([]byte(task))
	raw, err := os.ReadFile(filepath.Join(root, "evidence", hex.EncodeToString(name[:])+".json"))
	if err != nil {
		return nil, err
	}
	var bundle operator.LocalRemediationBundle
	if err = json.Unmarshal(raw, &bundle); err != nil {
		return nil, err
	}
	if err = operator.VerifyLocalRemediationBundle(&bundle, bundle.Expectations); err != nil {
		return nil, err
	}
	finding, err := db.GetFinding(changed.Snapshot.Findings[0].ID, 1)
	if err != nil || finding == nil || finding.State != model.StateRemediated {
		return nil, errors.New("scenario finding not verified")
	}
	if err = waitLocalObservation(ctx, changed.Snapshot.ObservedAt); err != nil {
		return nil, err
	}
	final, err := collector.Collect(ctx)
	if err != nil {
		return nil, err
	}
	finalDrift, err := assessment.Compare(changed.Snapshot, final.Snapshot)
	if err != nil {
		return nil, err
	}
	finalReceipt, err := custody(changed.Snapshot, &final.Snapshot)
	if err != nil {
		return nil, err
	}
	targetMu.Lock()
	count := writes
	targetMu.Unlock()
	if count != 1 {
		return nil, errors.New("scenario effect count mismatch")
	}
	result := &localScenarioResult{"local-runtime-scenario-v1", admissionSHA, finding.ID, finding.State, count, true, baseline, changed, final, drift, finalDrift, baseReceipt, driftReceipt, finalReceipt, &bundle}
	pins := localPins(result)
	if err := verifyLocalScenario(result, pins); err != nil {
		return nil, err
	}
	pinsRaw, err := json.Marshal(pins)
	if err != nil {
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(root, "trusted-pins.json"), pinsRaw, 0600); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(root, "scenario.json"), encoded, 0600); err != nil {
		return nil, err
	}
	return result, nil
}

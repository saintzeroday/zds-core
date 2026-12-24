package cmd

import (
	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/pkg/assessment"
	"os"
	"path/filepath"
	"reflect"
)

// Called before startup and under the operation lock for readiness. A partial
// custody commit needs offline inspection; it must never silently become a new
// baseline or grant another execution attempt.
func (s *stagingRuntime) recoveryConsistent() error {
	if s.cfg.Hardening != nil {
		if _, err := os.Lstat(filepath.Join(s.root, "custody.pending")); !os.IsNotExist(err) {
			return stagingDenied()
		}
	}
	raw, _, err := prepareStagingExport(s.root, s.cfg, true)
	if err != nil {
		return err
	}
	var out stagingExport
	if stagingStrict(raw, &out) != nil {
		return stagingDenied()
	}
	state, err := loadStagingState(s.root)
	if err != nil {
		return err
	}
	latest := map[string]stagingObservation{}
	for _, observation := range out.Observations {
		prior, ok := latest[observation.Snapshot.Source]
		if !ok || prior.Snapshot.ObservedAt < observation.Snapshot.ObservedAt {
			latest[observation.Snapshot.Source] = observation
		}
	}
	last := map[string]string{}
	for source, observation := range latest {
		id, err := assessment.SnapshotID(observation.Snapshot)
		if err != nil {
			return err
		}
		last[source] = "obs-" + id
	}
	if !reflect.DeepEqual(last, state.Last) {
		return stagingDenied()
	}
	exporter, ok := s.anchor.(chain.ProofExporter)
	if !ok || !exporter.Enabled() {
		return stagingDenied()
	}
	valid, _, err := exporter.Verify()
	if err != nil || !valid {
		return stagingDenied()
	}
	check := func(receipt *chain.PortableProof) error {
		if receipt == nil || len(receipt.Block.Entries) != 1 {
			return stagingDenied()
		}
		actual, err := exporter.ExportProof(receipt.Block.Entries[0].RecordID)
		if err != nil || !reflect.DeepEqual(actual, receipt) {
			return stagingDenied()
		}
		return nil
	}
	for _, observation := range out.Observations {
		if err := check(observation.Receipt); err != nil {
			return err
		}
	}
	for _, bundle := range out.Remediations {
		if bundle == nil || bundle.Receipt == nil {
			return stagingDenied()
		}
		if err := check(&bundle.Receipt.Anchor); err != nil {
			return err
		}
	}
	return nil
}

func (s *stagingRuntime) beginCustodyWrite() error {
	f, e := os.OpenFile(filepath.Join(s.root, "custody.pending"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return stagingDenied()
	}
	_, e = f.Write([]byte("incomplete custody operation; offline review required\n"))
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return syncProductionDirectory(s.root)
}
func (s *stagingRuntime) finishCustodyWrite() error {
	if e := os.Remove(filepath.Join(s.root, "custody.pending")); e != nil {
		return e
	}
	return syncProductionDirectory(s.root)
}

package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
	"github.com/spf13/cobra"
)

type catalogScanRequest struct {
	Targets           []modelrouter.CatalogTarget `json:"targets"`
	FixtureFiles      map[string]string           `json:"fixture_files"`
	FixtureObservedAt time.Time                   `json:"fixture_observed_at"`
}

func init() { rootCmd.AddCommand(newModelCatalogCommand()) }

func newModelCatalogCommand() *cobra.Command {
	command := &cobra.Command{Use: "model-catalog", Short: "Inspect model metadata and hypothetical archive storage; never download or schedule", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error { return fmt.Errorf("select model-catalog scan, plan or verify") }}
	scan := &cobra.Command{Use: "scan", Short: "Scan explicit public metadata or synthetic fixtures", Args: cobra.NoArgs, RunE: runModelCatalogScan}
	scan.Flags().String("request", "", "bounded local JSON with explicit repository targets")
	scan.Flags().String("fixtures", "", "directory of synthetic metadata fixtures (offline)")
	scan.Flags().Bool("live", false, "explicitly enable public Hugging Face metadata GETs only")
	_ = scan.MarkFlagRequired("request")
	plan := &cobra.Command{Use: "plan", Short: "Produce a quota-aware dry run from catalog and trusted local policy", Args: cobra.NoArgs, RunE: runModelCatalogPlan}
	plan.Flags().String("catalog", "", "catalog JSON from scan")
	plan.Flags().String("policy", "", "trusted local review and storage policy JSON")
	_ = plan.MarkFlagRequired("catalog")
	_ = plan.MarkFlagRequired("policy")
	verify := &cobra.Command{Use: "verify", SilenceUsage: true, Short: "Measure explicitly mapped local bytes; no custody or activation grant", Args: cobra.NoArgs, RunE: runModelCatalogInventory}
	verify.Flags().String("catalog", "", "catalog JSON from scan")
	verify.Flags().String("selection", "", "trusted bounded local mapping and read limits JSON")
	_ = verify.MarkFlagRequired("catalog")
	_ = verify.MarkFlagRequired("selection")
	command.AddCommand(scan, plan, verify)
	return command
}

func readModelCatalogJSON(name string, limit int64, out any) error {
	data, err := modelrouter.ReadCatalogFile(name, limit)
	if err != nil {
		return err
	}
	return modelrouter.DecodeCatalogJSON(bytes.NewReader(data), limit, out)
}

func runModelCatalogScan(cmd *cobra.Command, _ []string) error {
	requestName, _ := cmd.Flags().GetString("request")
	fixturesDir, _ := cmd.Flags().GetString("fixtures")
	live, _ := cmd.Flags().GetBool("live")
	var request catalogScanRequest
	if err := readModelCatalogJSON(requestName, 64<<10, &request); err != nil {
		return err
	}
	if len(request.Targets) < 1 || len(request.Targets) > 8 {
		return fmt.Errorf("scan requires 1-8 explicit targets")
	}
	var catalog *modelrouter.Catalog
	var err error
	if live {
		if fixturesDir != "" || len(request.FixtureFiles) != 0 || !request.FixtureObservedAt.IsZero() {
			return fmt.Errorf("live and fixture acquisition must remain separate")
		}
		catalog, err = modelrouter.ScanHuggingFaceCatalog(cmd.Context(), request.Targets)
	} else {
		if fixturesDir == "" || request.FixtureObservedAt.IsZero() || len(request.FixtureFiles) > 8 {
			return fmt.Errorf("offline scan requires bounded fixtures and explicit synthetic observation time")
		}
		absolute, err := filepath.Abs(fixturesDir)
		if err != nil {
			return fmt.Errorf("invalid fixture directory")
		}
		if err := modelrouter.ValidateArchiveDestination(absolute); err != nil {
			return err
		}
		fixtures := map[string][]byte{}
		for _, target := range request.Targets {
			name := request.FixtureFiles[target.Repository]
			if name == "" || filepath.Base(name) != name || filepath.Ext(name) != ".json" {
				return fmt.Errorf("fixture must be a selected json basename")
			}
			data, err := modelrouter.ReadCatalogFile(filepath.Join(absolute, name), modelrouter.CatalogMetadataLimit)
			if err != nil {
				return err
			}
			fixtures[target.Repository] = data
		}
		catalog, err = modelrouter.ScanHuggingFaceFixtures(cmd.Context(), request.Targets, fixtures, request.FixtureObservedAt)
		if err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	return writeModelCatalogJSON(cmd.OutOrStdout(), catalog)
}

func runModelCatalogPlan(cmd *cobra.Command, _ []string) error {
	catalogName, _ := cmd.Flags().GetString("catalog")
	policyName, _ := cmd.Flags().GetString("policy")
	var catalog modelrouter.Catalog
	var policy modelrouter.ArchivePolicy
	if err := readModelCatalogJSON(catalogName, modelrouter.CatalogDocumentLimit, &catalog); err != nil {
		return err
	}
	if err := readModelCatalogJSON(policyName, 128<<10, &policy); err != nil {
		return err
	}
	if policy.Capacity.Origin == "live_filesystem" {
		capacity, err := modelrouter.ObserveArchiveCapacity(cmd.Context(), policy.Destination)
		if err != nil {
			return err
		}
		policy.Capacity = capacity
	}
	plan, err := modelrouter.PlanModelArchive(cmd.Context(), catalog, policy)
	if err != nil {
		return err
	}
	return writeModelCatalogJSON(cmd.OutOrStdout(), plan)
}

func writeModelCatalogJSON(out io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil || len(data)+1 > modelrouter.CatalogDocumentLimit {
		return fmt.Errorf("catalog output exceeds budget or cannot be encoded")
	}
	data = append(data, '\n')
	n, err := out.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func runModelCatalogInventory(cmd *cobra.Command, _ []string) error {
	catalogName, _ := cmd.Flags().GetString("catalog")
	selectionName, _ := cmd.Flags().GetString("selection")
	var catalog modelrouter.Catalog
	var selection modelrouter.CatalogInventoryRequest
	if err := readModelCatalogJSON(catalogName, modelrouter.CatalogDocumentLimit, &catalog); err != nil {
		return err
	}
	if err := readModelCatalogJSON(selectionName, 128<<10, &selection); err != nil {
		return err
	}
	report, err := modelrouter.ReconcileCatalogInventory(cmd.Context(), catalog, selection)
	if err != nil {
		return err
	}
	if err := writeModelCatalogJSON(cmd.OutOrStdout(), report); err != nil {
		return err
	}
	if report.Status != "verified" {
		return fmt.Errorf("catalog inventory is not fully verified; inspect report")
	}
	return nil
}

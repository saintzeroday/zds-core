package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var easmDiscoverCmd = &cobra.Command{
	Use:   "discover",
	Short: "Run full EASM discovery on a domain",
	RunE:  runEASMDiscover,
}

func init() {
	easmCmd.AddCommand(easmDiscoverCmd)
	easmDiscoverCmd.Flags().String("domain", "", "domain to discover (required)")
	easmDiscoverCmd.Flags().Int64("tenant", 1, "tenant ID")
	easmDiscoverCmd.Flags().Bool("json", false, "output results as JSON")
	easmDiscoverCmd.MarkFlagRequired("domain")
}

func runEASMDiscover(cmd *cobra.Command, _ []string) error {
	domain, _ := cmd.Flags().GetString("domain")
	tenantID, _ := cmd.Flags().GetInt64("tenant")
	asJSON, _ := cmd.Flags().GetBool("json")

	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer db.Close()

	engine := easm.NewDiscoveryEngine(db, easm.WithTenantID(tenantID))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	fmt.Fprintf(os.Stderr, "[*] Starting EASM discovery for %s\n", domain)
	result, err := engine.FullDiscovery(ctx, domain)
	if err != nil {
		return fmt.Errorf("discovery failed: %w", err)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	}

	// Print subdomains.
	if len(result.Subdomains) > 0 {
		fmt.Printf("\nSubdomains discovered: %d\n", len(result.Subdomains))
		fmt.Printf("%-40s %-20s %-30s %s\n", "Subdomain", "Source", "IPs", "CNAME")
		fmt.Println("---------------------------------------- -------------------- ------------------------------ --------------------")
		for _, sub := range result.Subdomains {
			ips := ""
			if len(sub.IPs) > 0 {
				ips = sub.IPs[0]
				if len(sub.IPs) > 1 {
					ips += fmt.Sprintf(" (+%d)", len(sub.IPs)-1)
				}
			}
			fmt.Printf("%-40s %-20s %-30s %s\n",
				truncate(sub.Subdomain, 40),
				truncate(sub.Source, 20),
				truncate(ips, 30),
				truncate(sub.CNAME, 20))
		}
	} else {
		fmt.Println("\nNo subdomains discovered.")
	}

	// Print open ports.
	openPorts := 0
	for _, p := range result.Ports {
		if p.Open {
			openPorts++
		}
	}
	if openPorts > 0 {
		fmt.Printf("\nOpen ports: %d\n", openPorts)
		fmt.Printf("%-20s %s\n", "Host", "Port")
		fmt.Println("-------------------- ------")
		for _, p := range result.Ports {
			if p.Open {
				fmt.Printf("%-20s %d\n", p.Host, p.Port)
			}
		}
	} else {
		fmt.Println("\nNo open ports discovered.")
	}

	// Print assets.
	if len(result.Assets) > 0 {
		fmt.Printf("\nAssets saved: %d\n", len(result.Assets))
		fmt.Printf("%-6s %-16s %-30s %-12s %-8s %s\n",
			"ID", "Type", "Value", "Risk", "Score", "Source")
		fmt.Println("------ ---------------- ------------------------------ ------------ -------- --------------------")
		for _, a := range result.Assets {
			fmt.Printf("%-6d %-16s %-30s %-12s %-8d %s\n",
				a.ID, truncate(a.Type, 16), truncate(a.Value, 30),
				a.RiskLevel, a.RiskScore, truncate(a.Source, 20))
		}
	}

	fmt.Printf("\nDiscovery complete for %s\n", domain)
	return nil
}

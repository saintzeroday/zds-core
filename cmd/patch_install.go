package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/scanner"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var patchInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Install a patch on a Windows host via WinRM",
	Long:  "Downloads and installs a specific KB update on a Windows host using the WUA COM API over WinRM.",
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		user, _ := cmd.Flags().GetString("user")
		password, _ := cmd.Flags().GetString("password")
		insecure, _ := cmd.Flags().GetBool("insecure")
		patchID, _ := cmd.Flags().GetInt64("id")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		if target == "" {
			fmt.Fprintln(os.Stderr, "error: --target is required")
			os.Exit(1)
		}
		if user == "" {
			fmt.Fprintln(os.Stderr, "error: --user is required")
			os.Exit(1)
		}
		if password == "" {
			fmt.Fprintln(os.Stderr, "error: --password is required")
			os.Exit(1)
		}
		if patchID == 0 {
			fmt.Fprintln(os.Stderr, "error: --id (patch ID) is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		patch, err := db.GetPatchEntry(patchID, tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting patch: %v\n", err)
			os.Exit(1)
		}
		if patch == nil {
			fmt.Fprintf(os.Stderr, "error: patch %d not found\n", patchID)
			os.Exit(1)
		}
		if patch.KBArticle == "" {
			fmt.Fprintf(os.Stderr, "error: patch %d has no KB article — cannot install without KB reference\n", patchID)
			os.Exit(1)
		}

		// Look up asset for deployment tracking
		existing, err := db.GetAssetByIP("internal", target)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error looking up asset: %v\n", err)
			os.Exit(1)
		}

		var assetID int64
		if existing != nil {
			assetID = existing.ID
		}

		// Create deployment record
		var deployID int64
		if assetID > 0 {
			d := &model.PatchDeployment{
				TenantID:     tid,
				PatchID:      patchID,
				AssetID:      assetID,
				Status:       "installing",
				RebootNeeded: patch.RebootRequired,
			}
			deployID, err = db.InsertPatchDeployment(d)
			if err != nil {
				fmt.Fprintf(os.Stderr, "warning: could not create deployment record: %v\n", err)
			}
		}

		fmt.Printf("[*] Installing %s (%s) on %s...\n", patch.KBArticle, patch.PackageName, target)

		sr, result, err := scanner.RunPatchInstall(target, user, password, !insecure, patch.KBArticle)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			if deployID > 0 {
				db.UpdateDeploymentStatus(deployID, tid, "failed", err.Error())
			}
			db.UpdatePatchStatus(patchID, "failed")
			os.Exit(1)
		}

		if _, err := db.InsertScanRun(sr); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not save scan run: %v\n", err)
		}

		fmt.Printf("[+] Install completed in %.1fs\n", sr.EndTime.Sub(sr.StartTime).Seconds())
		fmt.Printf("[+] Status: %s\n", result.Status)
		fmt.Printf("[+] Message: %s\n", result.Message)

		if result.RebootRequired {
			fmt.Println("[!] Reboot required to complete installation")
		}

		if result.Status == "installed" {
			db.UpdatePatchStatus(patchID, "installed")
			if deployID > 0 {
				db.UpdateDeploymentStatus(deployID, tid, "installed", "")
			}
		} else if result.Status == "not_found" {
			if deployID > 0 {
				db.UpdateDeploymentStatus(deployID, tid, "failed", result.Message)
			}
			fmt.Fprintf(os.Stderr, "[!] %s not found in pending updates — may already be installed\n", patch.KBArticle)
		} else {
			db.UpdatePatchStatus(patchID, "failed")
			if deployID > 0 {
				db.UpdateDeploymentStatus(deployID, tid, "failed", result.Message)
			}
		}
	},
}

func init() {
	patchInstallCmd.Flags().String("target", "", "target IP or hostname (required)")
	patchInstallCmd.Flags().String("user", "", "WinRM username (required)")
	patchInstallCmd.Flags().String("password", "", "WinRM password (required)")
	patchInstallCmd.Flags().Bool("insecure", false, "use HTTP/5985 instead of HTTPS/5986")
	patchInstallCmd.Flags().Int64("id", 0, "patch ID to install (required)")
	patchInstallCmd.Flags().String("tenant", "default", "tenant slug")
	patchCmd.AddCommand(patchInstallCmd)
}

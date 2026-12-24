package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/threatintel"
	"github.com/spf13/cobra"
)

var threatintelExtractCmd = &cobra.Command{
	Use:   "extract",
	Short: "Extract IOCs from a text file",
	Run: func(cmd *cobra.Command, args []string) {
		filePath, _ := cmd.Flags().GetString("file")
		source, _ := cmd.Flags().GetString("source")

		if filePath == "" {
			fmt.Fprintln(os.Stderr, "error: --file is required")
			os.Exit(1)
		}

		data, err := os.ReadFile(filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading file: %v\n", err)
			os.Exit(1)
		}

		if source == "" {
			source = filePath
		}

		entries := threatintel.ExtractIOCsFromText(string(data), source)

		if len(entries) == 0 {
			fmt.Println("No IOCs extracted.")
			return
		}

		fmt.Fprintf(os.Stderr, "[*] extracted %d IOCs from %s\n", len(entries), filePath)

		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(entries)
	},
}

func init() {
	threatintelExtractCmd.Flags().String("file", "", "path to text file (required)")
	threatintelExtractCmd.Flags().String("source", "", "source label for extracted IOCs (defaults to filename)")
	threatintelCmd.AddCommand(threatintelExtractCmd)
}

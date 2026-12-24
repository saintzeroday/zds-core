package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/saintzeroday/zds-core/forensic"
	"github.com/saintzeroday/zds-core/forensic/memimage"
	"github.com/saintzeroday/zds-core/forensic/memscan"
	"github.com/spf13/cobra"
)

var (
	edrhookISF     string
	edrhookClean   string
	edrhookProcess string
	edrhookJSON    bool
)

// findISF auto-locates a single ntkrnlmp ISF under the common Volatility symbol
// directories when --isf is not given.
func findISF() string {
	home, _ := os.UserHomeDir()
	roots := []string{
		filepath.Join(home, ".local/lib"),
		filepath.Join(home, ".cache/volatility3"),
		"/usr/lib/python3/dist-packages/volatility3/symbols",
	}
	var found []string
	for _, root := range roots {
		filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err == nil && info != nil && !info.IsDir() &&
				strings.Contains(p, "ntkrnlmp") && strings.HasSuffix(p, ".json.xz") {
				found = append(found, p)
			}
			return nil
		})
	}
	if len(found) == 1 {
		return found[0]
	}
	return ""
}

var forensicEdrhookCmd = &cobra.Command{
	Use:   "edrhook [image.raw]",
	Short: "Native kernel analysis: find the process hooking/injecting the EDR",
	Long: "Pure-Go Windows memory forensics: enumerates processes, walks VADs and " +
		"loaded modules, detects injected executable regions and inline ntdll " +
		"hooks, and returns an INFECTED/CLEAN verdict with the offending process " +
		"and the malware's location. Needs the matching Volatility ISF symbol " +
		"file (--isf, or auto-located). Pass --clean <baseline.raw> to suppress " +
		"benign self-modifying processes (e.g. Defender's JIT).",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		isf := edrhookISF
		if isf == "" {
			isf = findISF()
		}
		if isf == "" {
			return fmt.Errorf("no ISF symbol file: pass --isf <ntkrnlmp...json.xz> (run `vol -f %s windows.info` once to fetch it)", args[0])
		}
		img, err := memimage.Open(args[0], isf, 0, 0)
		if err != nil {
			return err
		}
		defer img.Close()

		opts := memimage.AnalyzeOptions{OnlyProcess: edrhookProcess}
		if edrhookClean != "" {
			clean, err := memimage.Open(edrhookClean, isf, 0, 0)
			if err != nil {
				return fmt.Errorf("open clean baseline: %w", err)
			}
			defer clean.Close()
			opts.Clean = clean
		}

		rep, err := img.Analyze(opts)
		if err != nil {
			return err
		}
		if edrhookJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(rep)
		}
		var sb strings.Builder
		rep.WriteText(&sb)
		fmt.Print(sb.String())
		return nil
	},
}

var (
	memscanJSON    bool
	memscanRules   string
	memscanMinLen  int
	memscanMaxSize int64
)

// loadMemscanRules compiles the optional YARA rule file for a memscan run.
func loadMemscanRules() (*memscan.RuleSet, error) {
	if memscanRules == "" {
		return nil, nil
	}
	data, err := os.ReadFile(memscanRules)
	if err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	rs, err := memscan.CompileRules(string(data))
	if err != nil {
		return nil, fmt.Errorf("compile rules: %w", err)
	}
	return rs, nil
}

func memscanOptions(rs *memscan.RuleSet) memscan.Options {
	return memscan.Options{
		Rules:        rs,
		MinStringLen: memscanMinLen,
		MaxSize:      memscanMaxSize,
		Progress: func(scanned, total int64) {
			if total > 0 {
				fmt.Fprintf(os.Stderr, "\rscanning… %3d%%", scanned*100/total)
			}
		},
	}
}

var forensicMemscanCmd = &cobra.Command{
	Use:   "memscan [image.raw]",
	Short: "Scan a raw memory image for anti-EDR / injection indicators",
	Long: "Streams a raw memory image (any size, bounded memory) and reports " +
		"anti-EDR, injection, and known-tooling indicators, optional YARA hits, " +
		"and high-entropy regions. Triage — confirm process-level EDR hooks with " +
		"the Volatility edrhook plugin.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		rs, err := loadMemscanRules()
		if err != nil {
			return err
		}
		report, err := memscan.ScanImage(args[0], memscanOptions(rs))
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr) // end progress line
		if memscanJSON {
			return report.WriteJSON(os.Stdout)
		}
		report.WriteText(os.Stdout)
		return nil
	},
}

var forensicMemdiffCmd = &cobra.Command{
	Use:   "memscan-diff [clean.raw] [dirty.raw]",
	Short: "Diff a suspected-dirty memory image against a clean baseline",
	Long: "Scans a known-clean baseline image and a suspected-dirty image of the " +
		"same host, then reports the indicators present ONLY in the dirty image. " +
		"This is the clean-vs-dirty workflow for pinning down what changed.",
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		rs, err := loadMemscanRules()
		if err != nil {
			return err
		}
		opts := memscanOptions(rs)
		clean, err := memscan.ScanImage(args[0], opts)
		if err != nil {
			return fmt.Errorf("clean image: %w", err)
		}
		dirty, err := memscan.ScanImage(args[1], opts)
		if err != nil {
			return fmt.Errorf("dirty image: %w", err)
		}
		fmt.Fprintln(os.Stderr) // end progress line
		diff := memscan.Diff(clean, dirty)
		if memscanJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(diff)
		}
		diff.WriteText(os.Stdout)
		return nil
	},
}

var (
	edrsilencerISF    string
	edrsilencerClean  string
	edrsilencerNetISF string
	edrsilencerSvcISF string
	edrsilencerJSON   bool
)

// attachAuxISFs wires the optional netscan (tcpip) and svcscan (services) symbol
// tables onto an image: explicit flag first, else the bundled Volatility table
// matching the image's Windows build. Missing tables are not an error — the
// corroboration passes report themselves unavailable.
func attachAuxISFs(img *memimage.Image, netFlag, svcFlag string) {
	build, _ := img.BuildNumber()
	net := netFlag
	if net == "" {
		net = selectBundledISF("netscan", build)
	}
	if net != "" {
		_ = img.LoadNetworkISF(net)
	}
	svc := svcFlag
	if svc == "" {
		svc = selectBundledISF("services", build)
	}
	if svc != "" {
		_ = img.LoadServicesISF(svc)
	}
}

// findBundledSymbolDir locates Volatility's bundled per-build symbol tables for a
// kind ("netscan" or "services"), i.e. .../framework/symbols/windows/<kind>.
func findBundledSymbolDir(kind string) string {
	home, _ := os.UserHomeDir()
	roots := []string{
		filepath.Join(home, ".local/lib"),
		"/usr/lib/python3/dist-packages",
		"/usr/local/lib",
	}
	want := filepath.Join("framework", "symbols", "windows", kind)
	var found string
	for _, root := range roots {
		filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err != nil || info == nil || !info.IsDir() {
				return nil
			}
			if found == "" && strings.HasSuffix(p, want) {
				found = p
			}
			return nil
		})
		if found != "" {
			return found
		}
	}
	return ""
}

// selectBundledISF returns the x64 bundled table for a kind whose build is the
// highest that does not exceed the image build. build==0 falls back to the
// highest available table.
func selectBundledISF(kind string, build uint32) string {
	dir := findBundledSymbolDir(kind)
	if dir == "" {
		return ""
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	pick := pickHighestLE(names, kind+"-win10-", build)
	if pick == "" {
		return ""
	}
	return filepath.Join(dir, pick)
}

// pickHighestLE chooses the "<prefix><build>-x64.json" file whose embedded build
// is the greatest ≤ target (or the greatest overall when target==0). Pure so it
// can be unit-tested without a symbols tree.
func pickHighestLE(names []string, prefix string, target uint32) string {
	best := ""
	var bestBuild uint32
	for _, n := range names {
		if !strings.HasPrefix(n, prefix) || !strings.HasSuffix(n, "-x64.json") {
			continue
		}
		mid := strings.TrimSuffix(strings.TrimPrefix(n, prefix), "-x64.json")
		var b uint32
		if _, err := fmt.Sscanf(mid, "%d", &b); err != nil {
			continue
		}
		if target != 0 && b > target {
			continue
		}
		if best == "" || b > bestBuild {
			best, bestBuild = n, b
		}
	}
	return best
}

var forensicEdrsilencerCmd = &cobra.Command{
	Use:   "edrsilencer [image.raw]",
	Short: "Native WFP analysis: find EDRSilencer-planted filters that silence EDR egress",
	Long: "Pure-Go Windows memory forensics for the EDRSilencer technique (WFP-based " +
		"EDR silencing). Reads the BFE persistent policy store from the SYSTEM hive " +
		"and carves it for persistent WFP BLOCK filters, reporting which binary each " +
		"one silences (the FWPM_CONDITION_ALE_APP_ID NT device path) plus EDRSilencer " +
		"attribution strings, and returns an INFECTED/CLEAN verdict. Needs the " +
		"matching Volatility ISF symbol file (--isf, or auto-located) — the same " +
		"kernel ISF as edrhook. Pass --clean <baseline.raw> to suppress pre-existing " +
		"legitimate WFP policy.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		isf := edrsilencerISF
		if isf == "" {
			isf = findISF()
		}
		if isf == "" {
			return fmt.Errorf("no ISF symbol file: pass --isf <ntkrnlmp...json.xz> (run `vol -f %s windows.info` once to fetch it)", args[0])
		}
		img, err := memimage.Open(args[0], isf, 0, 0)
		if err != nil {
			return err
		}
		defer img.Close()
		attachAuxISFs(img, edrsilencerNetISF, edrsilencerSvcISF)

		var opts memimage.EDRSilencerOptions
		if edrsilencerClean != "" {
			clean, err := memimage.Open(edrsilencerClean, isf, 0, 0)
			if err != nil {
				return fmt.Errorf("open clean baseline: %w", err)
			}
			defer clean.Close()
			opts.Clean = clean
		}

		rep, err := img.AnalyzeEDRSilencer(opts)
		if err != nil {
			return err
		}
		if edrsilencerJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(rep)
		}
		var sb strings.Builder
		rep.WriteText(&sb)
		fmt.Print(sb.String())
		return nil
	},
}

var (
	netscanISF    string
	netscanNetISF string
	netscanJSON   bool
	svcscanISF    string
	svcscanSvcISF string
	svcscanJSON   bool
)

var forensicNetscanCmd = &cobra.Command{
	Use:   "netscan [image.raw]",
	Short: "Pool-scan TCP/UDP endpoints and their owning processes + connection state",
	Long: "Scans the image for network endpoint pool tags (TcpE/TcpL/UdpA) and recovers " +
		"each one's owning process and TCP state — including the SYN_SENT endpoints that " +
		"betray WFP ALE_AUTH_CONNECT blocking (the EDRSilencer network fingerprint). Needs " +
		"the kernel ISF (--isf) plus a tcpip symbol table (--net-isf, or auto-located).",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		isf := netscanISF
		if isf == "" {
			isf = findISF()
		}
		if isf == "" {
			return fmt.Errorf("no kernel ISF: pass --isf <ntkrnlmp...json.xz>")
		}
		img, err := memimage.Open(args[0], isf, 0, 0)
		if err != nil {
			return err
		}
		defer img.Close()
		net := netscanNetISF
		if net == "" {
			build, _ := img.BuildNumber()
			net = selectBundledISF("netscan", build)
		}
		if net != "" {
			_ = img.LoadNetworkISF(net) // best-effort; TCP falls back to auto-discovery
		}
		eps, err := img.ScanNetEndpoints()
		if err != nil {
			return err
		}
		if netscanJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(eps)
		}
		fmt.Printf("%-8s %-12s %-8s %-8s %-7s %s\n", "PROTO", "STATE", "LPORT", "RPORT", "PID", "PROCESS")
		for _, e := range eps {
			fmt.Printf("%-8s %-12s %-8d %-8d %-7d %s\n", e.Proto, e.State, e.LocalPort, e.RemotePort, e.PID, e.Process)
		}
		return nil
	},
}

var forensicSvcscanCmd = &cobra.Command{
	Use:   "svcscan [image.raw]",
	Short: "Recover the service table from services.exe (find the BFE svchost, etc.)",
	Long: "Scans services.exe memory for the serH service-record tag and recovers each " +
		"service's name, state, type, and hosting PID — e.g. the svchost.exe hosting the " +
		"BFE (Base Filtering Engine) that enforces WFP filters. Needs the kernel ISF " +
		"(--isf) plus a services symbol table (--svc-isf, or auto-located).",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		isf := svcscanISF
		if isf == "" {
			isf = findISF()
		}
		if isf == "" {
			return fmt.Errorf("no kernel ISF: pass --isf <ntkrnlmp...json.xz>")
		}
		img, err := memimage.Open(args[0], isf, 0, 0)
		if err != nil {
			return err
		}
		defer img.Close()
		svc := svcscanSvcISF
		if svc == "" {
			build, _ := img.BuildNumber()
			svc = selectBundledISF("services", build)
		}
		if svc == "" {
			return fmt.Errorf("no services symbol table: pass --svc-isf <services-*.json> (Volatility ships these under framework/symbols/windows/services)")
		}
		if err := img.LoadServicesISF(svc); err != nil {
			return err
		}
		svcs, err := img.ScanServices()
		if err != nil {
			return err
		}
		if svcscanJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(svcs)
		}
		fmt.Printf("%-30s %-16s %-7s %s\n", "SERVICE", "STATE", "PID", "BINARY")
		for _, s := range svcs {
			fmt.Printf("%-30s %-16s %-7d %s\n", s.Name, s.State, s.PID, s.BinaryPath)
		}
		return nil
	},
}

var forensicCmd = &cobra.Command{
	Use:   "forensic",
	Short: "Forensic helpers — evidence hashing and YARA rule validation",
}

var forensicHashCmd = &cobra.Command{
	Use:   "hash [file]",
	Short: "Compute the SHA-256 evidence hash of a file",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		h, err := forensic.HashFile(args[0])
		if err != nil {
			return err
		}
		fmt.Printf("%s  %s\n", h, args[0])
		return nil
	},
}

var forensicYaraCmd = &cobra.Command{
	Use:   "yara [rule-file]",
	Short: "Parse and validate a YARA rule",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		if err := forensic.ValidateYARARule(string(data)); err != nil {
			return fmt.Errorf("invalid YARA rule: %w", err)
		}
		meta, err := forensic.ParseYARARule(string(data))
		if err != nil {
			return err
		}
		fmt.Printf("valid YARA rule\n  name:      %s\n  severity:  %s\n  strings:   %d\n  condition: %s\n",
			meta.Name, meta.Severity, len(meta.StringIDs), meta.Condition)
		return nil
	},
}

func init() {
	for _, c := range []*cobra.Command{forensicMemscanCmd, forensicMemdiffCmd} {
		c.Flags().BoolVar(&memscanJSON, "json", false, "output JSON")
		c.Flags().StringVar(&memscanRules, "rules", "", "optional YARA rule file")
		c.Flags().IntVar(&memscanMinLen, "min-len", 6, "minimum carved string length")
		c.Flags().Int64Var(&memscanMaxSize, "max-size", 0, "max image size in bytes (0 = default 64 GiB)")
	}
	forensicEdrhookCmd.Flags().StringVar(&edrhookISF, "isf", "", "Volatility ISF symbol file (auto-located if omitted)")
	forensicEdrhookCmd.Flags().StringVar(&edrhookClean, "clean", "", "clean baseline image to suppress benign self-modifying processes")
	forensicEdrhookCmd.Flags().StringVar(&edrhookProcess, "process", "", "restrict analysis to this process name")
	forensicEdrhookCmd.Flags().BoolVar(&edrhookJSON, "json", false, "output JSON")

	forensicEdrsilencerCmd.Flags().StringVar(&edrsilencerISF, "isf", "", "Volatility ISF symbol file (auto-located if omitted)")
	forensicEdrsilencerCmd.Flags().StringVar(&edrsilencerClean, "clean", "", "clean baseline image to suppress pre-existing WFP policy")
	forensicEdrsilencerCmd.Flags().StringVar(&edrsilencerNetISF, "net-isf", "", "tcpip symbol table for netscan corroboration (auto-located if omitted)")
	forensicEdrsilencerCmd.Flags().StringVar(&edrsilencerSvcISF, "svc-isf", "", "services symbol table to locate the BFE svchost (auto-located if omitted)")
	forensicEdrsilencerCmd.Flags().BoolVar(&edrsilencerJSON, "json", false, "output JSON")

	forensicNetscanCmd.Flags().StringVar(&netscanISF, "isf", "", "kernel ISF symbol file (auto-located if omitted)")
	forensicNetscanCmd.Flags().StringVar(&netscanNetISF, "net-isf", "", "tcpip symbol table (auto-located if omitted)")
	forensicNetscanCmd.Flags().BoolVar(&netscanJSON, "json", false, "output JSON")

	forensicSvcscanCmd.Flags().StringVar(&svcscanISF, "isf", "", "kernel ISF symbol file (auto-located if omitted)")
	forensicSvcscanCmd.Flags().StringVar(&svcscanSvcISF, "svc-isf", "", "services symbol table (auto-located if omitted)")
	forensicSvcscanCmd.Flags().BoolVar(&svcscanJSON, "json", false, "output JSON")

	forensicCmd.AddCommand(forensicHashCmd, forensicYaraCmd, forensicMemscanCmd, forensicMemdiffCmd, forensicEdrhookCmd, forensicEdrsilencerCmd, forensicNetscanCmd, forensicSvcscanCmd)
	rootCmd.AddCommand(forensicCmd)
}

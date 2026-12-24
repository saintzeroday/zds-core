package memimage

import (
	"fmt"
	"sort"
	"strings"
)

// edrsilencer.go orchestrates the WFP-silencing passes into a single verdict:
// whether EDRSilencer (or a clone) planted persistent WFP BLOCK filters, which
// binary each one silences, and the attribution evidence. The primary,
// deterministic pass is the BFE registry policy carve (wfp.go). An optional clean
// baseline of the same host suppresses any persistent WFP filters that are
// legitimately present (a host may run its own WFP policy), the same idea as the
// edrhook --clean suppression.

// SilencerFinding is one attributable WFP-silencing observation.
type SilencerFinding struct {
	KeyPath   string   // registry path of the filter blob
	ValueName string   // GUID value name
	AppIDPath string   // silenced target's NT device path
	KnownEDR  bool     // silenced binary is a known EDR/security product
	Signature []string // EDRSilencer attribution strings found in the blob
	Attack    string   // MITRE ATT&CK technique
	Detail    string
	Endpoints []string // netscan corroboration: the silenced process's network endpoints
}

// EDRSilencerReport is the full WFP-silencing analysis result.
type EDRSilencerReport struct {
	Image      string
	ImageKind  string // "raw" or "crashdump-full"
	KernelBase uint64
	KernelDTB  uint64
	ControlSet int
	PolicyKey  string
	BlobsSeen  int
	Findings   []SilencerFinding
	Baseline   string
	// Corroboration passes (populated only when the aux symbol tables are loaded).
	BFEHostPID uint64 // svchost PID hosting BFE (0 = unknown)
	BFENote    string // why BFE host PID is absent, if so
	NetNote    string // netscan availability note
}

// Infected is the true/false verdict.
func (r *EDRSilencerReport) Infected() bool { return len(r.Findings) > 0 }

// EDRSilencerOptions tunes an analysis.
type EDRSilencerOptions struct {
	// Clean, if non-nil, is a known-good baseline of the same host; a filter whose
	// (key,value,app-id) also appears in the baseline is treated as pre-existing
	// legitimate WFP policy and dropped.
	Clean *Image
}

// AnalyzeEDRSilencer runs the WFP registry carve and produces a verdict.
func (img *Image) AnalyzeEDRSilencer(opts EDRSilencerOptions) (*EDRSilencerReport, error) {
	res, err := img.ScanEDRSilencer()
	if err != nil {
		return nil, err
	}
	rep := &EDRSilencerReport{
		Image:      img.L.f.Name(),
		ImageKind:  img.L.Kind(),
		KernelBase: img.KernelBase,
		KernelDTB:  img.KernelDTB,
		ControlSet: res.ControlSet,
		PolicyKey:  res.PolicyKey,
		BlobsSeen:  res.BlobsSeen,
	}

	var suppress map[string]bool
	if opts.Clean != nil {
		rep.Baseline = opts.Clean.L.f.Name()
		suppress = opts.Clean.silencerBaselineSet()
	}

	for _, filt := range res.Filters {
		if suppress != nil && suppress[silencerKey(filt)] {
			continue // present in the clean baseline too — pre-existing policy
		}
		detail := describeFilter(filt)
		attack := "T1562.006" // Impair Defenses: Indicator Blocking
		rep.Findings = append(rep.Findings, SilencerFinding{
			KeyPath:   filt.KeyPath,
			ValueName: filt.ValueName,
			AppIDPath: filt.AppIDPath,
			KnownEDR:  filt.KnownEDR,
			Signature: filt.Signature,
			Attack:    attack,
			Detail:    detail,
		})
	}

	sort.SliceStable(rep.Findings, func(i, j int) bool {
		// Known-EDR silencing first, then by silenced path.
		if rep.Findings[i].KnownEDR != rep.Findings[j].KnownEDR {
			return rep.Findings[i].KnownEDR
		}
		return rep.Findings[i].AppIDPath < rep.Findings[j].AppIDPath
	})

	img.corroborate(rep)
	return rep, nil
}

// corroborate runs the optional svcscan/netscan passes when their symbol tables
// are loaded: it records the BFE host PID and cross-references each silenced
// binary against network endpoints stuck in SYN_SENT (the WFP ALE_AUTH_CONNECT
// blocking fingerprint). Absent symbol tables leave explanatory notes, never
// errors — the registry verdict stands on its own.
func (img *Image) corroborate(rep *EDRSilencerReport) {
	// svcscan: locate the BFE-hosting svchost.
	if pid, err := img.FindServiceHostPID("BFE"); err == nil {
		rep.BFEHostPID = pid
	} else {
		rep.BFENote = err.Error()
	}

	// netscan: map SYN_SENT endpoints by owning PID, then attach to each finding
	// whose silenced binary is a running process.
	eps, err := img.ScanNetEndpoints()
	if err != nil {
		rep.NetNote = err.Error()
		return
	}
	byPID := map[uint64][]string{}
	synSent := false
	for _, e := range eps {
		tag := "active"
		if e.State == "SYN_SENT" {
			tag = "BLOCKED(SYN_SENT)"
			synSent = true
		}
		byPID[e.PID] = append(byPID[e.PID],
			fmt.Sprintf("%s :%d -> :%d [%s] %s", e.Process, e.LocalPort, e.RemotePort, e.State, tag))
	}
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if f.AppIDPath == "" {
			continue
		}
		procs, err := img.FindProcesses(baseName(f.AppIDPath))
		if err != nil {
			continue
		}
		for _, p := range procs {
			f.Endpoints = append(f.Endpoints, byPID[p.PID]...)
		}
	}
	switch {
	case len(eps) == 0:
		rep.NetNote = "netscan ran; no endpoints recovered"
	case synSent:
		rep.NetNote = fmt.Sprintf("netscan ran; %d endpoints, SYN_SENT blocking observed", len(eps))
	default:
		rep.NetNote = fmt.Sprintf("netscan ran; %d endpoints, none SYN_SENT "+
			"(WFP block is transient — take pre/post captures to prove egress loss)", len(eps))
	}
}

// silencerBaselineSet returns the (key,value,app-id) identity of every WFP filter
// blob in a clean image, for suppression.
func (img *Image) silencerBaselineSet() map[string]bool {
	set := map[string]bool{}
	res, err := img.ScanEDRSilencer()
	if err != nil {
		return set
	}
	for _, f := range res.Filters {
		set[silencerKey(f)] = true
	}
	return set
}

func silencerKey(f WFPFilter) string {
	return strings.ToLower(f.KeyPath + "|" + f.ValueName + "|" + f.AppIDPath)
}

func describeFilter(f WFPFilter) string {
	var b strings.Builder
	if f.AppIDPath != "" {
		fmt.Fprintf(&b, "silences %s", f.AppIDPath)
		if f.KnownEDR {
			b.WriteString(" [known EDR]")
		}
	} else if f.Provider {
		b.WriteString("EDRSilencer provider record")
	} else {
		b.WriteString("persistent WFP filter blob")
	}
	if len(f.Signature) > 0 {
		fmt.Fprintf(&b, "; attribution: %s", strings.Join(f.Signature, ", "))
	}
	return b.String()
}

// WriteText renders a human-readable verdict, matching the edrhook report style.
func (r *EDRSilencerReport) WriteText(sb *strings.Builder) {
	verdict := "CLEAN"
	if r.Infected() {
		verdict = "INFECTED"
	}
	fmt.Fprintf(sb, "Native EDRSilencer (WFP) analysis: %s\n", r.Image)
	fmt.Fprintf(sb, "  image format: %s\n", r.ImageKind)
	fmt.Fprintf(sb, "  kernel base: %#x  DTB: %#x\n", r.KernelBase, r.KernelDTB)
	if r.PolicyKey != "" {
		fmt.Fprintf(sb, "  policy store: %s (control set %03d, %d blob(s) scanned)\n", r.PolicyKey, r.ControlSet, r.BlobsSeen)
	} else {
		fmt.Fprintf(sb, "  policy store: none reachable (no persistent WFP policy in this image)\n")
	}
	if r.Baseline != "" {
		fmt.Fprintf(sb, "  baseline:    %s (pre-existing WFP policy suppressed)\n", r.Baseline)
	}
	if r.BFEHostPID != 0 {
		fmt.Fprintf(sb, "  BFE host:    svchost.exe PID %d (Base Filtering Engine)\n", r.BFEHostPID)
	} else if r.BFENote != "" {
		fmt.Fprintf(sb, "  BFE host:    unresolved (%s)\n", r.BFENote)
	}
	if r.NetNote != "" {
		fmt.Fprintf(sb, "  netscan:     %s\n", r.NetNote)
	}
	fmt.Fprintf(sb, "  VERDICT:     %s (%d finding(s))\n", verdict, len(r.Findings))
	if len(r.Findings) == 0 {
		return
	}
	fmt.Fprintln(sb, "\n  Silenced target / evidence")
	for _, f := range r.Findings {
		tag := ""
		if f.KnownEDR {
			tag = " *"
		}
		fmt.Fprintf(sb, "  - %s%s\n", f.Detail, tag)
		fmt.Fprintf(sb, "    %s\\%s [%s]\n", f.KeyPath, f.ValueName, f.Attack)
		for _, s := range f.Endpoints {
			fmt.Fprintf(sb, "    corroboration: %s endpoint %s\n", baseName(f.AppIDPath), s)
		}
	}
}

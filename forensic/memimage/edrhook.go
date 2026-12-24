package memimage

import (
	"fmt"
	"sort"
	"strings"
)

// edrhook.go orchestrates the native passes into a single verdict: which
// process is hooking/injecting (into the EDR or a host process), true/false
// infection, and the malware's location. An optional clean baseline image
// suppresses benign self-modifying processes (Windows Defender's MpEngine JITs
// RWX private memory legitimately — the classic malfind false positive).

// Finding is one piece of attributable evidence.
type Finding struct {
	PID      uint64
	Process  string
	Kind     string // "injected_code", "ntdll_hook", "unlinked_module"
	Location string // VA / function / module
	Detail   string
	Attack   string // MITRE ATT&CK technique
}

// Report is the full native analysis result.
type Report struct {
	Image      string
	KernelBase uint64
	KernelDTB  uint64
	Processes  int
	Findings   []Finding
	Baseline   string   // clean image used to suppress noise, if any
	Warnings   []string // acquisition or layout limitations; no clean conclusion
}

// Infected reports positive findings. False does not establish completeness;
// callers must also inspect Warnings.
func (r *Report) Infected() bool { return len(r.Findings) > 0 }

// addWarning bounds diagnostics independently of image size and process count.
func (r *Report) addWarning(message string) {
	const maxWarnings = 64
	if len(r.Warnings) == maxWarnings {
		r.Warnings = append(r.Warnings, "additional coverage warnings omitted")
		return
	}
	if len(r.Warnings) > maxWarnings {
		return
	}
	if len(message) > 512 {
		message = message[:512] + "..."
	}
	r.Warnings = append(r.Warnings, strings.ReplaceAll(message, "\n", "; "))
}

// AnalyzeOptions tunes an analysis.
type AnalyzeOptions struct {
	// Clean, if non-nil, is a known-good baseline of the same host; findings whose
	// process also exhibits the same class of finding in the baseline are dropped.
	Clean *Image
	// OnlyProcess, if set, restricts analysis to processes with this name.
	OnlyProcess string
}

// Analyze runs every native pass and produces a verdict.
func (img *Image) Analyze(opts AnalyzeOptions) (*Report, error) {
	procs, err := img.ProcessesChecked()
	if err != nil && len(procs) == 0 {
		return nil, err
	}
	rep := &Report{
		Image:      img.L.f.Name(),
		KernelBase: img.KernelBase,
		KernelDTB:  img.KernelDTB,
		Processes:  len(procs),
	}
	if err != nil {
		rep.addWarning(fmt.Sprintf("process enumeration coverage: %v", err))
	}
	for _, warning := range img.L.Warnings() {
		rep.addWarning(warning)
	}
	vadErr := img.VadLayoutStatus()
	if vadErr != nil {
		rep.addWarning(fmt.Sprintf("%v; VAD-dependent injection analysis unavailable", vadErr))
	}

	ntdllBase, _, nerr := img.NtdllBase()
	if nerr != nil {
		rep.addWarning(fmt.Sprintf("ntdll hook analysis unavailable: %v", nerr))
	}

	// Baseline suppression sets.
	var baseInjProcs map[string]bool
	var baseHooks map[string]bool
	if opts.Clean != nil {
		rep.Baseline = opts.Clean.L.f.Name()
		var baselineErr error
		baseInjProcs, baseHooks, baselineErr = opts.Clean.baselineSets()
		if baselineErr != nil {
			rep.addWarning(baselineErr.Error())
		}
	}

	selected := 0
	for _, p := range procs {
		if opts.OnlyProcess != "" && !strings.EqualFold(p.Name, opts.OnlyProcess) {
			continue
		}
		selected++

		// Pass 1: injected executable private regions (malfind).
		var regions []InjectedRegion
		if vadErr == nil {
			var coverageErr error
			regions, coverageErr = img.InjectedRegionsChecked(p)
			if coverageErr != nil {
				rep.addWarning(fmt.Sprintf("PID %d injection coverage: %v", p.PID, coverageErr))
			}
		}
		for _, r := range regions {
			if baseInjProcs != nil && baseInjProcs[toLowerASCII(p.Name)] {
				continue // process JITs RWX in the clean baseline too — benign
			}
			rep.Findings = append(rep.Findings, Finding{
				PID:      p.PID,
				Process:  p.Name,
				Kind:     "injected_code",
				Location: fmt.Sprintf("%#x-%#x", r.Vad.Start, r.Vad.End),
				Detail:   fmt.Sprintf("%s private region, mz=%v, first=%x", r.Vad.ProtString(), r.HasMZ, r.FirstBytes),
				Attack:   "T1055",
			})
		}

		// Pass 2: inline-hooked ntdll stubs (only where ntdll is resident).
		if nerr == nil {
			hooks, herr := img.InspectNtdllHooks(p, ntdllBase)
			if herr == nil {
				unknown := len(sensitiveNtFuncs) - len(hooks)
				for _, h := range hooks {
					if h.State == StubUnknown {
						unknown++
					}
					if h.State != StubHooked {
						continue
					}
					key := p.Name + "!" + h.Func
					if baseHooks != nil && baseHooks[key] {
						continue // hooked in the clean baseline too
					}
					detail := fmt.Sprintf("inline detour first=%x", h.FirstBytes)
					if h.Target != 0 {
						detail += fmt.Sprintf(" -> %#x", h.Target)
					}
					if h.TargetMod != "" {
						detail += " in " + h.TargetMod
					}
					rep.Findings = append(rep.Findings, Finding{
						PID:      p.PID,
						Process:  p.Name,
						Kind:     "ntdll_hook",
						Location: fmt.Sprintf("%s @ %#x", h.Func, h.VA),
						Detail:   detail,
						Attack:   "T1562.001",
					})
				}
				if unknown > 0 {
					rep.addWarning(fmt.Sprintf("PID %d ntdll hook coverage: %d functions unavailable or unrecognized", p.PID, unknown))
				}
			} else {
				rep.addWarning(fmt.Sprintf("PID %d ntdll hook coverage: %v", p.PID, herr))
			}
		}

		// Pass 3: unlinked loaded modules (reflective injection).
		modules, moduleErr := img.ModulesChecked(p)
		if moduleErr != nil {
			rep.addWarning(fmt.Sprintf("PID %d loader coverage: %v", p.PID, moduleErr))
		}
		for _, m := range modules {
			// A partial list can mimic unlinking. Keep this pass inconclusive
			// instead of treating acquisition gaps as positive evidence.
			if moduleErr != nil {
				break
			}
			if !m.Unlinked() {
				continue
			}
			rep.Findings = append(rep.Findings, Finding{
				PID:      p.PID,
				Process:  p.Name,
				Kind:     "unlinked_module",
				Location: fmt.Sprintf("%s @ %#x", m.BaseName, m.Base),
				Detail:   fmt.Sprintf("present in load=%v mem=%v init=%v", m.InLoad, m.InMem, m.InInit),
				Attack:   "T1055.001",
			})
		}
	}
	if selected == 0 {
		rep.addWarning("no processes matched the requested analysis scope")
	}

	sort.SliceStable(rep.Findings, func(i, j int) bool {
		if rep.Findings[i].PID != rep.Findings[j].PID {
			return rep.Findings[i].PID < rep.Findings[j].PID
		}
		return rep.Findings[i].Kind < rep.Findings[j].Kind
	})
	return rep, nil
}

// baselineSets returns the process names that legitimately show injected regions
// and the "process!func" ntdll hooks present in a clean image, for suppression.
func (img *Image) baselineSets() (injProcs, hooks map[string]bool, coverageErr error) {
	injProcs = map[string]bool{}
	hooks = map[string]bool{}
	procs, err := img.ProcessesChecked()
	if err != nil {
		return nil, nil, fmt.Errorf("baseline process enumeration failed; suppression disabled: %w", err)
	}
	if len(img.L.Warnings()) != 0 {
		return nil, nil, fmt.Errorf("baseline acquisition incomplete; suppression disabled")
	}
	ntdllBase, _, nerr := img.NtdllBase()
	incomplete := 0
	if nerr != nil {
		incomplete++
	}
	for _, p := range procs {
		regions, regionErr := img.InjectedRegionsChecked(p)
		if regionErr != nil {
			incomplete++
		}
		if len(regions) > 0 {
			injProcs[toLowerASCII(p.Name)] = true
		}
		if nerr == nil {
			if hs, err := img.InspectNtdllHooks(p, ntdllBase); err == nil {
				if len(hs) != len(sensitiveNtFuncs) {
					incomplete++
				}
				for _, h := range hs {
					if h.State == StubUnknown {
						incomplete++
					}
					if h.State == StubHooked {
						hooks[p.Name+"!"+h.Func] = true
					}
				}
			} else {
				incomplete++
			}
		}
	}
	if incomplete > 0 {
		return nil, nil, fmt.Errorf("baseline has %d coverage gaps; suppression disabled", incomplete)
	}
	return
}

// WriteText renders a human-readable verdict.
func (r *Report) WriteText(sb *strings.Builder) {
	verdict := "CLEAN"
	if r.Infected() {
		verdict = "INFECTED"
	} else if len(r.Warnings) != 0 {
		verdict = "INCOMPLETE"
	}
	fmt.Fprintf(sb, "Native EDR-hook analysis: %s\n", r.Image)
	fmt.Fprintf(sb, "  kernel base: %#x  DTB: %#x  processes: %d\n", r.KernelBase, r.KernelDTB, r.Processes)
	if r.Baseline != "" {
		fmt.Fprintf(sb, "  baseline:    %s\n", r.Baseline)
	}
	fmt.Fprintf(sb, "  VERDICT:     %s (%d finding(s))\n", verdict, len(r.Findings))
	for _, warning := range r.Warnings {
		fmt.Fprintf(sb, "  WARNING:     %s\n", warning)
	}
	if len(r.Findings) == 0 {
		return
	}
	fmt.Fprintln(sb, "\n  PID    Process           Kind             Location / Detail")
	for _, f := range r.Findings {
		fmt.Fprintf(sb, "  %-6d %-17s %-16s %s\n", f.PID, f.Process, f.Kind, f.Location)
		fmt.Fprintf(sb, "         %s [%s]\n", f.Detail, f.Attack)
	}
}

package memimage

import (
	"bytes"
	"fmt"
	"strings"
)

// wfp.go carves the Windows Filtering Platform (WFP) policy that EDRSilencer and
// its clones leave behind. EDRSilencer adds PERSISTENT WFP filters that BLOCK a
// target binary's outbound traffic, so the filters serialize into the BFE
// registry policy store:
//
//	HKLM\SYSTEM\CurrentControlSet\Services\BFE\Parameters\Policy\Persistent\{Filter,Provider,...}
//
// which lives in the SYSTEM hive and is therefore present in a memory capture.
// This reads those blobs via the native registry engine and scores them for the
// EDRSilencer signature: the target EDR binary's NT device path embedded in the
// FWPM_CONDITION_ALE_APP_ID app-id blob, plus the tool's hardcoded provider and
// filter strings. Full NDR deserialization is unnecessary — the load-bearing
// evidence (silenced app path + attribution strings) is carveable directly.

// EDRSilencer's hardcoded provider/filter strings. The provider-description
// string is the strongest single tell; clones (FireBlock, EDRSilencer-BOF) may
// alter these, so a hit is attribution, not a requirement.
var edrSilencerSignatures = []string{
	"Microsoft Windows WFP Built-in custom provider.",
	"Custom Outbound Filter",
	"EDRSilencer",
}

// knownEDRBinaries are process image names whose silencing is high-signal. The
// scan reports every app-id path regardless; a match here just raises severity.
var knownEDRBinaries = map[string]bool{
	"mssense.exe":              true, // Microsoft Defender for Endpoint
	"msmpeng.exe":              true, // Defender AV engine
	"senseir.exe":              true, // Defender live response
	"sensecncproxy.exe":        true,
	"sensendr.exe":             true,
	"csfalconservice.exe":      true, // CrowdStrike
	"csfalconcontainer.exe":    true,
	"sentinelagent.exe":        true, // SentinelOne
	"sentinelservicehost.exe":  true,
	"sentinelstaticengine.exe": true,
	"elastic-agent.exe":        true, // Elastic
	"elastic-endpoint.exe":     true,
	"wazuh-agent.exe":          true, // Wazuh
	"ossec-agent.exe":          true,
	"xagt.exe":                 true, // FireEye / Trellix
	"cylancesvc.exe":           true, // Cylance
	"cybereason.exe":           true,
	"cortexxdr.exe":            true, // Palo Alto Cortex
	"traps.exe":                true,
	"carbonblack.exe":          true, // VMware Carbon Black
	"repmgr.exe":               true,
	"sophosfs.exe":             true, // Sophos
	"savservice.exe":           true,
	"ekrn.exe":                 true, // ESET
	"nissrv.exe":               true,
}

// WFPFilter is one carved WFP policy blob and what it silences.
type WFPFilter struct {
	KeyPath   string   // registry path of the containing key
	ValueName string   // GUID value name, if the blob is a value
	AppIDPath string   // silenced target's NT device path (FWPM_CONDITION_ALE_APP_ID)
	KnownEDR  bool     // AppIDPath basename is a known EDR/security binary
	Signature []string // EDRSilencer attribution strings present in the blob
	Provider  bool     // blob sits under the Provider subkey
}

// WFPResult is the EDRSilencer registry-carve outcome.
type WFPResult struct {
	ControlSet int
	PolicyKey  string
	Filters    []WFPFilter // entries that carried an app-id path and/or a signature
	BlobsSeen  int
}

// Suspicious reports whether any carved blob is EDRSilencer-consistent.
func (r *WFPResult) Suspicious() bool { return len(r.Filters) > 0 }

// ScanEDRSilencer reads the BFE persistent policy store from the SYSTEM hive and
// carves it for EDRSilencer-consistent WFP filters.
func (img *Image) ScanEDRSilencer() (*WFPResult, error) {
	ro, err := img.reg()
	if err != nil {
		return nil, err
	}
	sys, err := img.SystemHive()
	if err != nil {
		return nil, err
	}
	cs := img.currentControlSet(sys)
	csName := fmt.Sprintf("ControlSet%03d", cs)

	res := &WFPResult{ControlSet: cs}
	// Persistent is the class EDRSilencer uses; BootTime is checked too since some
	// variants and boot-time policy land there.
	for _, class := range []string{"Persistent", "BootTime"} {
		key, err := img.GetKey(sys, csName, "Services", "BFE", "Parameters", "Policy", class)
		if err != nil {
			continue
		}
		res.PolicyKey = fmt.Sprintf(`HKLM\SYSTEM\%s\Services\BFE\Parameters\Policy\%s`, csName, class)
		basePath := res.PolicyKey
		img.walkPolicy(ro, sys, key.NodeVA, basePath, false, res)
	}
	return res, nil
}

// walkPolicy recursively descends a policy key, carving every binary value it
// finds. underProvider marks the Provider subtree so provider blobs are labeled.
func (img *Image) walkPolicy(ro *regOffsets, h *Hive, nodeVA uint64, path string, underProvider bool, res *WFPResult) {
	if res.BlobsSeen > 100000 {
		return // runaway guard
	}
	// Carve values at this level.
	vals, _ := img.Values(h, &RegKey{NodeVA: nodeVA})
	for _, v := range vals {
		if len(v.Data) == 0 {
			continue
		}
		res.BlobsSeen++
		if f, ok := carveWFPBlob(v.Data); ok {
			f.KeyPath = path
			f.ValueName = v.Name
			f.Provider = underProvider
			res.Filters = append(res.Filters, f)
		}
	}
	// Recurse into subkeys.
	img.eachSubkey(ro, h, nodeVA, func(childVA uint64, name string) bool {
		child := underProvider || equalFold(name, "Provider")
		img.walkPolicy(ro, h, childVA, path+`\`+name, child, res)
		return true
	})
}

// carveWFPBlob inspects one serialized policy blob for the EDRSilencer signature.
// It returns a populated WFPFilter and true if the blob carries an app-id NT path
// and/or a known attribution string.
func carveWFPBlob(data []byte) (WFPFilter, bool) {
	var f WFPFilter
	// Attribution strings (stored UTF-16LE in the NDR payload).
	for _, sig := range edrSilencerSignatures {
		if containsUTF16Fold(data, sig) {
			f.Signature = append(f.Signature, sig)
		}
	}
	// App-id path: an NT device path is the FWPM_CONDITION_ALE_APP_ID value.
	if p := carveAppIDPath(data); p != "" {
		f.AppIDPath = p
		f.KnownEDR = knownEDRBinaries[strings.ToLower(baseName(p))]
	}
	if f.AppIDPath == "" && len(f.Signature) == 0 {
		return WFPFilter{}, false
	}
	return f, true
}

// carveAppIDPath extracts the first UTF-16LE NT device path ("\Device\Harddisk...")
// ending in an executable image from a blob.
func carveAppIDPath(data []byte) string {
	for _, s := range utf16leStrings(data, 8) {
		low := strings.ToLower(s)
		if strings.HasPrefix(low, `\device\harddisk`) && strings.HasSuffix(low, ".exe") {
			return s
		}
	}
	return ""
}

// currentControlSet resolves HKLM\SYSTEM\Select\Current, defaulting to 1.
func (img *Image) currentControlSet(sys *Hive) int {
	key, err := img.GetKey(sys, "Select")
	if err != nil {
		return 1
	}
	vals, err := img.Values(sys, key)
	if err != nil {
		return 1
	}
	for _, v := range vals {
		if equalFold(v.Name, "Current") && len(v.Data) >= 4 {
			n := int(uint32(v.Data[0]) | uint32(v.Data[1])<<8 | uint32(v.Data[2])<<16 | uint32(v.Data[3])<<24)
			if n >= 1 && n <= 999 {
				return n
			}
		}
	}
	return 1
}

// --- carving helpers --------------------------------------------------------

// containsUTF16Fold reports whether needle appears in data as a UTF-16LE run,
// ASCII-case-insensitively.
func containsUTF16Fold(data []byte, needle string) bool {
	enc := toUTF16LE(strings.ToLower(needle))
	low := utf16LowerCopy(data)
	return bytes.Contains(low, enc)
}

// toUTF16LE encodes an ASCII-range string to UTF-16LE bytes.
func toUTF16LE(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for i := 0; i < len(s); i++ {
		out = append(out, s[i], 0)
	}
	return out
}

// utf16LowerCopy returns a copy of data with ASCII uppercase low bytes folded to
// lowercase (leaving the high byte of each UTF-16 code unit intact), so a folded
// UTF-16LE needle can be found with a plain byte search.
func utf16LowerCopy(data []byte) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	for i := 0; i+1 < len(out); i += 2 {
		if out[i+1] == 0 && out[i] >= 'A' && out[i] <= 'Z' {
			out[i] += 32
		}
	}
	return out
}

// utf16leStrings extracts printable UTF-16LE runs of at least minLen characters.
func utf16leStrings(data []byte, minLen int) []string {
	var out []string
	var cur []byte
	flush := func() {
		if len(cur) >= minLen {
			out = append(out, string(cur))
		}
		cur = cur[:0]
	}
	for i := 0; i+1 < len(data); i += 2 {
		lo, hi := data[i], data[i+1]
		if hi == 0 && lo >= 0x20 && lo < 0x7f {
			cur = append(cur, lo)
		} else {
			flush()
		}
	}
	flush()
	return out
}

// baseName returns the final path component of a Windows path.
func baseName(p string) string {
	if i := strings.LastIndexByte(p, '\\'); i >= 0 {
		return p[i+1:]
	}
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

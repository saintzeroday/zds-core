# Detecting EDRSilencer (WFP-Based EDR Silencing) - Memory Forensics Methodology

Defensive DFIR writeup for the `forensic edrsilencer` command
(native engine in `forensic/memimage/`). Detection and analysis only.

## Problem statement

An attacker who lands on an endpoint wants the EDR agent to stop talking to its
cloud console so their subsequent actions go unreported. The injection/hooking
family (see the `forensic edrhook` writeup) does this by tampering with the EDR
*process* - hooking its ntdll stubs or mapping code into it. **EDRSilencer does
not touch the process at all.** It leaves the agent running, healthy, and
un-hooked, then uses the Windows Filtering Platform (WFP) to **drop the agent's
outbound network traffic at the kernel filter layer**, so telemetry never leaves
the box. The console shows the host as quiet, not compromised.

This tool answers a single operational question against a memory image: *has any
process installed WFP filters that block a security agent's outbound traffic -
true or false - and if so, which agent binary is being silenced?*

## What EDRSilencer is

EDRSilencer (netero1010) is a WFP abuse tool. It enumerates running processes,
matches them against a built-in list of EDR/AV executables, and for each match
adds WFP filters that **block that binary's outbound network traffic**. The
mechanics:

- **Keyed to the target binary by NT device path.** Each filter carries an
  `FWPM_CONDITION_ALE_APP_ID` condition whose value is the target's *kernel* path
  - `\Device\HarddiskVolumeN\Program Files\<vendor>\<edr>.exe`, UTF-16LE - not
  the friendly `C:\...` path. WFP matches on this at connect time.
- **Installed at the ALE connect-authorization layers.**
  `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `...V6`. This layer is consulted when a
  process calls `connect()`; the decision is made **before the SYN is ever put on
  the wire.**
- **Action `FWP_ACTION_BLOCK`.** The connect attempt is denied.
- **Maximum weight `0xFFFFFFFFFFFFFFFF`.** The filter outranks anything else at
  the layer, so a permissive vendor rule can't win.
- **Flag `FWPM_FILTER_FLAG_PERSISTENT`.** The filter survives reboot. This is the
  operator's whole point - silence that outlives a restart - and, as it turns
  out, the reason the attack is recoverable from a memory image (see below).

The crucial contrast with the injection/hooking family: **EDRSilencer never opens
a handle to the EDR process, never writes its memory, never creates a thread in
it, never patches a syscall stub.** All of `forensic edrhook`'s signals - RWX
VADs, inline ntdll hooks, cross-process inject handles, remote threads - come
back **clean**. The tampering lives entirely in kernel filter state and its
serialized on-disk form, not in the victim's address space.

### ATT&CK mapping

| Technique  | Name                                              |
|------------|---------------------------------------------------|
| T1562.006  | Impair Defenses: Indicator Blocking               |
| T1562.001  | Impair Defenses: Disable or Modify Tools          |

The traffic-blocking primitive is indicator blocking (T1562.006); the intent and
effect - neutralizing a security tool - is T1562.001.

## Why it's detectable from memory

A dynamic (non-persistent) WFP filter lives only in kernel pool as a `FWPS_FILTER`
/ `FWPM_FILTER0` object. Carving those out of arbitrary pool is possible but
fragile - no stable pool tag contract, structures chase pointers across the
address space, and nothing serializes them to a place with a schema.

EDRSilencer's persistence choice is what makes it clean to detect. **A persistent
filter must survive reboot, so the Base Filtering Engine (BFE) serializes it into
the registry policy store:**

```
HKLM\SYSTEM\CurrentControlSet\Services\BFE\Parameters\Policy\Persistent\Filter\
```

Each persistent filter is one registry value under that key, GUID-named, holding
an **NDR-serialized blob**: a 16-byte header followed by the NDR (RPC marshalling)
payload that encodes the provider, the conditions (including the `ALE_APP_ID`
device path), the action, the weight, and the display strings. BFE reads these at
boot and re-instantiates the live filters.

That store lives in the **SYSTEM hive**, and the SYSTEM hive is resident in a raw
physical memory capture (it's a mapped, actively-used hive - the kernel keeps its
cells in memory). So the persistent-filter blobs are **sitting in the image**,
schema and all. We don't have to reconstruct kernel filter objects; we read the
same bytes BFE will read at next boot.

> Honest limit: this recovers **persistent** filters only. A run of EDRSilencer
> that added filters *without* the persistent flag (or a different tool doing
> dynamic-only blocking) leaves nothing in the registry path - those filters
> exist solely in kernel pool for the life of the boot, and this method will not
> see them. In practice EDRSilencer sets persistent, and dynamic-only silencing
> is self-defeating (it dies at reboot), but the limitation is real and stated up
> front. Pool-carving of dynamic filters is future work, not this pass.

## The detection signals, ranked

Four signals, strongest first. The verdict keys on the first; the rest attribute,
harden, and corroborate.

### 1. PRIMARY - silenced binary's NT device path in an ALE_APP_ID (deterministic)

Inside a `Persistent\Filter` blob, an `FWPM_CONDITION_ALE_APP_ID` condition
carries the target binary's kernel path as **UTF-16LE**:

```
\Device\HarddiskVolumeN\Program Files\<vendor>\<edr>.exe
```

A persistent WFP filter whose app-id condition names a security agent's
executable is the deterministic signal. Legitimate software does not persist a
max-weight block filter against your EDR's binary. Extract the path, normalize
`\Device\HarddiskVolumeN` back to a drive letter where a `DosDevices` mapping is
available, and that string *is* the silenced product.

### 2. ATTRIBUTION - EDRSilencer's hardcoded strings (near-zero false positive)

The upstream tool writes three fixed strings into the objects it creates, and
they serialize into the same blobs:

| Field | Value |
|-------|-------|
| Provider name | `Microsoft Corporation` |
| Provider description | `Microsoft Windows WFP Built-in custom provider.` |
| Filter display name | `Custom Outbound Filter` |

Finding these UTF-16LE strings co-located with a block filter attributes the
activity to EDRSilencer (or an unmodified derivative) with near-zero false
positive rate - no legitimate provider ships that exact combination as a custom
provider masquerading under the Microsoft name. **Caveat:** these are trivially
editable. A forked/cloned tool can change all three. So attribution strings
*raise confidence* but their absence does **not** clear the host - fall back to
the structural signature below.

### 3. STRUCTURAL - the filter shape itself (clone-resistant)

Independent of any string, the *shape* of the filter is the tell:

```
action = FWP_ACTION_BLOCK
layer  = FWPM_LAYER_ALE_AUTH_CONNECT_V4  (or _V6)
weight = 0xFFFFFFFFFFFFFFFF   (max)
flags  = FWPM_FILTER_FLAG_PERSISTENT
+ an ALE_APP_ID condition naming a specific executable
```

A persistent, maximum-weight, outbound-connect **block** filter scoped to a
single application is the EDRSilencer pattern regardless of what a clone renames
its provider to. This is the signature that survives cosmetic evasion.

### 4. CORROBORATION - silenced process stuck pre-connect (weak, transient)

Because the block sits at `ALE_AUTH_CONNECT`, the victim's `connect()` is refused
before the SYN leaves. If the EDR retries, its TCP endpoints for the console
appear in **SYN_SENT** and **never reach ESTABLISHED** (or fail outright). If the
image includes network state (netscan pass), the silenced binary showing outbound
connections wedged in SYN_SENT to its cloud endpoints corroborates *active
impact*.

This is deliberately ranked last and labelled weak. It is transient (a snapshot
may catch the socket between retries, or after the agent gave up), and it
**overlaps with ordinary outages** - a real network problem produces the same
SYN_SENT picture. Use it only to confirm that a filter you already found is
actually biting right now, never as a standalone signal.

## How ZDS Core implements it

Same design philosophy as `forensic edrhook`: reconstruct the OS's own bookkeeping
from raw bytes, pure Go, built into the ZDS Core binary, driven by the kernel ISF
so it stays correct across builds. Where `edrhook` walks processes and VADs, this
command walks the **registry**.

### Primary pass - native registry-hive engine (no extra symbols)

A pure-Go registry engine in `forensic/memimage`:

1. **Locate the loaded hives.** Walk the kernel's `CmpHiveListHead` list of
   `_CMHIVE` structures to find the in-memory SYSTEM hive. Offsets come from the
   kernel ISF already loaded for process/VAD work - **no additional symbol tables
   are required for this pass.**
2. **Read registry cells.** Implement hive cell-index translation (the storage /
   bin / cell addressing the configuration manager uses) so a key path resolves
   to its value cells straight out of the mapped hive - the same walk the kernel
   does, done over the captured bytes.
3. **Reach the BFE store.** Navigate
   `ControlSet\Services\BFE\Parameters\Policy\Persistent\Filter\` and read every
   GUID-named value (the NDR-serialized filter blobs).
4. **Carve the blobs.** Skip the 16-byte header, parse enough of the NDR payload
   to pull the signals: the `ALE_APP_ID` device path (PRIMARY), the three
   attribution strings (ATTRIBUTION), and the action / layer / weight / flags
   (STRUCTURAL). String extraction is UTF-16LE-aware; structural fields are read
   at their marshalled offsets.

### Verdict

```
INFECTED  if  any Persistent\Filter blob is a BLOCK + ALE_AUTH_CONNECT
              + max-weight + PERSISTENT filter whose ALE_APP_ID names an
              executable  (structural signal; attribution strings raise
              confidence when present)
CLEAN     otherwise
```

Emitted through a new `forensic edrsilencer` command with the **same UX as
`forensic edrhook`** - per-filter evidence rows (silenced binary path, provider,
display name, layer, weight, GUID) plus a top-line INFECTED/CLEAN verdict, and a
verdict-only mode for scripting.

### Secondary passes (require extra symbol tables)

- **netscan corroboration** - enumerate network endpoints and flag the silenced
  binary's console connections stuck in SYN_SENT (signal 4). Optional; needs the
  network-object offsets.
- **svcscan** - locate the `svchost.exe` instance hosting the BFE service, to tie
  the live service to the on-disk policy and (where present) timeline the filter
  additions. Optional; needs service-object symbols.

Both are corroboration, not the verdict, and are gated behind their symbol
requirements so the primary registry pass runs with nothing but the base ISF.

### Clean-baseline suppression

As with `edrhook --clean`, an analyst can pass a known-clean image of the same
build. Any persistent filter present in **both** images is baseline and
suppressed, so only filters *new to the suspect image* trip the verdict. This
absorbs the rare environment that legitimately ships persistent WFP filters (some
enterprise host-firewall/EDR products do) without hand-maintaining an allowlist.

## Methodology / usage

How an analyst uses this:

1. **Run it.**
   ```bash
   forensic edrsilencer /evidence/suspect.raw
   ```
   Add `--clean /evidence/baseline.raw` to diff against a known-good capture of
   the same build.

2. **Read the verdict.** `INFECTED` means at least one persistent block filter is
   scoped to an executable at the ALE connect layer. `CLEAN` means the persistent
   filter store holds nothing matching the structural signature. Remember the
   limitation: `CLEAN` here means *no persistent silencing filter was found*, not
   *the host was never silenced by any means*.

3. **Cross-reference the silenced path.** Take the `ALE_APP_ID` path from each
   evidence row and confirm it against the EDR/AV actually installed on the host.
   `\Device\HarddiskVolumeN\Program Files\<vendor>\<edr>.exe` resolving to your
   deployed agent's binary is confirmation the operator was targeting *your*
   defensive tooling specifically.

4. **Confirm active impact (optional).** If netscan is available, check whether
   the silenced binary's console connections are wedged in SYN_SENT - that shows
   the block is biting, not merely staged.

5. **Prove causality (stretch).** The strongest report is a **pre/post pair**:
   capture before the suspected silencing and after. The persistent filter present
   only in the post-capture, naming the EDR binary, is clean causal evidence -
   the same baseline-diff discipline the `edrhook` writeup uses.

### Command quick reference

| Command / flag | What it does | Symbols needed |
|----------------|--------------|----------------|
| `forensic edrsilencer <image.raw>` | Registry pass; carves `Persistent\Filter` blobs; INFECTED/CLEAN verdict | Base kernel ISF only |
| `--clean <baseline.raw>` | Suppress filters present in a known-clean image of the same build | Base kernel ISF only |
| `--verdict-only` | Print exactly `INFECTED` / `CLEAN` for scripting | Base kernel ISF only |
| `--netscan` | Corroborate with SYN_SENT endpoints on the silenced binary (signal 4) | + network-object symbols |
| `--svcscan` | Locate the BFE-hosting svchost to tie service to policy | + service-object symbols |

## Limitations

- **A snapshot is state, not change.** A single image shows the filter *exists*,
  not *when* or *by whom* it was added. Pre/post captures (above) recover
  causality; one capture cannot.
- **No native "filter GUID X blocked connection Y" audit trail.** WFP can log
  filter matches, but that's **opt-in diagnostic logging** (event tracing /
  auditpol), enabled ahead of time - it is not present in a raw memory image. We
  can prove a block *filter* is installed and, weakly, that a socket is stuck; we
  cannot pull a per-connection drop log out of the capture because it was never
  recorded.
- **Non-persistent filters are out of scope.** The registry path only holds
  persistent filters. Dynamic-only WFP blocking lives in kernel pool and is not
  covered by this method (pool-carving is future work).
- **Clone tools can alter attribution strings.** The three hardcoded strings are
  editable; a modified derivative defeats signal 2. The structural signature
  (signal 3) is the fallback and does not depend on the strings, but a
  sufficiently rewritten tool that also changes the *shape* (e.g. a different
  weight or a permit-with-different-mechanism approach) would need its own
  signature.
- **Path normalization is best-effort.** Mapping `\Device\HarddiskVolumeN` to a
  drive letter needs a live `DosDevices` mapping in the image; without it the raw
  device path is still reported, just not drive-lettered.

## References

- **EDRSilencer** - netero1010, GitHub.
  <https://github.com/netero1010/EDRSilencer>
- **Quarkslab** - "WFP: Persistent state under the hood" (BFE persistent policy
  store / NDR serialization internals).
  <https://blog.quarkslab.com/>
- **Microsoft** - `FWPM_FILTER0` structure and `FwpmFilterAdd0` function
  (WFP management API, filter fields, flags, weight, conditions).
  <https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0>
  ·
  <https://learn.microsoft.com/en-us/windows/win32/api/fwpmk/nf-fwpmk-fwpmfilteradd0>
- **GhouLSec** - "Forensics on EDRSilencer Events."
- **iPurple Team** - "EDR Silencing" (technique walkthrough and detection).
- **SigmaHQ** - `registry_set_susp_wfp_filter_added` (detection rule for WFP
  filters written to the persistent policy store).
- **Huntress** - "Silencing the EDR Silencers."

---

*Built with ZDS Core (`forensic edrsilencer`). Native engine:
`forensic/memimage/`. Sibling methodology: `docs/edr-hook-detection.md`,
`docs/edr-hook-writeup.md`.*

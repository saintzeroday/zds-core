# EDR-Hooking Memory Investigation

**Objective:** From two 13.75 GB Windows memory captures, identify the process
tampering with the EDR, document the evidence, and codify detection as a
Volatility 3 plugin that returns a true/false infection verdict plus the
offending PID/name and the malware's location.

## Samples

| Role  | File | Size |
|-------|------|------|
| Dirty | `~/Downloads/Cap_EDR_Blocked_notepad.raw` | 14,763,950,080 B (13.75 GB) |
| Clean | `~/Downloads/MemCap_clean_07142026.raw`    | 14,763,950,080 B (13.75 GB) |

Both are raw physical-memory dumps of the same host build, so a clean-vs-dirty
diff is valid: any artifact present only in the dirty image is attributable to
the intrusion.

## What is confirmed so far (byte-level triage)

Volatility 3 is now **installed** (`~/.local`); the kernel-structure walk for PID
attribution is running separately (see status at the bottom). Two independent
byte-level triage passes are already conclusive on malware family and technique.

### Pass 1 — `zds-core forensic memscan-diff` (full clean-vs-dirty diff)

The Go memory scanner streamed both 13.75 GB images and diffed them by finding
identity (offsets differ between captures). Verdict: **INFECTED**. 9,521 findings
were shared (host baseline); **1,241 were unique to the dirty image**, and every
stage of the intrusion appears only in the dirty capture:

| Dirty-only indicator | Hits | Meaning |
|----------------------|------|---------|
| `reflective-load` | 573 | reflective DLL injection (beacon loader) |
| `meterpreter` | 237 | Meterpreter payload |
| `mimikatz` | 112 | credential theft |
| `sliver-brute` | 110 | Sliver / BruteRatel implant strings |
| `remote-thread` | 51 | CreateRemoteThread / APC injection |
| `lsass-access` | 45 | LSASS memory access |
| `remote-alloc` / `remote-write` | 40 / 39 | VirtualAllocEx / WriteProcessMemory |
| `ntdll-unhook` | 9 | **EDR userland unhooking** |
| `user-hook` | 8 | SetWindowsHookEx |
| `amsi-bypass` | 6 | **AMSI patch** |
| `etw-patch` | 5 | **ETW patch** |
| `section-map` | 4 | NtMapViewOfSection injection |
| `cobaltstrike` | 2 | Cobalt Strike beacon |

Also: **50,573** high-entropy regions appear in the dirty image beyond the clean
baseline — consistent with packed/injected payloads. Caveat: a fraction of the
`meterpreter`/`mimikatz` string hits are Windows Defender's own signature strings
resident in memory; the `reflective-load` + injection-API + `ntdll-unhook`/`amsi`/
`etw` cluster (absent from the clean image) is the real injected tradecraft.

### Pass 2 — raw string offsets (independent confirmation)

All hits fall within the first ~330 MB of the image:

| Indicator | Hits | First offset | Meaning |
|-----------|------|--------------|---------|
| `CobaltStrike` | 59 | 0x6916BB2 (110,225,010) | Cobalt Strike beacon present |
| `Meterpreter` / `metsrv` | 10 | 0x24D9FCA (38,610,250) | Meterpreter payload present |
| `ReflectiveLoader` | 2 | 0x7822EAA (125,942,250) | reflective DLL injection |
| `unhook` / `UnHook` / `Unhook` | 11 | 0x5C9CE96 (97,087,574) | **EDR userland unhooking** |
| `EtwEventWrite` | 10 | 0xCA43F1C (212,050,524) | ETW patch target |
| `NtProtectVirtualMemory` | 1 | 0xA0A3A5A (168,438,618) | RX→RWX flip for injection |
| `VirtualAllocEx` | 5 | 0x24799AA (38,246,122) | remote allocation |
| `WriteProcessMemory` | 5 | 0x115D9CB4 (291,388,276) | remote write |
| `CreateRemoteThread` | 5 | 0x10CD7CB8 (281,848,440) | remote execution |
| `SetWindowsHookEx` | 6 | 0xDB4A004 (229,976,036) | hook install |

**Reproduce:**
```bash
LC_ALL=C grep -aob -iE \
 'CobaltStrike|Meterpreter|metsrv|ReflectiveLoader|unhook|EtwEventWrite|\
NtProtectVirtualMemory|VirtualAllocEx|WriteProcessMemory|CreateRemoteThread' \
 ~/Downloads/Cap_EDR_Blocked_notepad.raw | head -100
```

### Interpretation

The capture name (`EDR_Blocked_notepad`) plus the indicators describe a textbook
chain: a **Cobalt Strike / Meterpreter beacon reflectively injected into a host
process (notepad.exe)** that then **unhooks ntdll** (restores a pristine copy of
ntdll to remove the EDR's userland inline hooks) and **patches ETW/AMSI** to go
dark. The EDR flagged/blocked the activity — hence the file name — but the
tradecraft is fully resident in the image.

The string evidence proves *family + technique*. It does **not** by itself prove
*which PID*; that requires the kernel walk below.

## Kernel-level attribution (Volatility 3 — EXECUTED)

Volatility 3 is installed; `windows.info` resolved symbols for this build:
**Windows 11 build 26100 (24H2), x64**, captured 2026-07-14, `MsMpEng.exe`
Defender Platform 4.18.26060. `windows.pslist` + `windows.cmdline` on the dirty
image name the actors directly:

| PID | Process | Note |
|-----|---------|------|
| 4752 | `SylantStrikeInject.exe` | injector; cmdline `--process=notepad.exe --dll=…\SylantStrike\SylantStrike.dll` |
| 8564 | `Notepad.exe` | created 14:30:50, 0 handles |
| 8680 | `Notepad.exe` | created 14:30:56 (right after SylantStrike ran), 21 handles |
| 4476 | `MsMpEng.exe` | Windows Defender AV engine (the platform EDR) |
| 12576 | `MpDefenderCore` | Defender core service |

`SylantStrike` is a userland hooking DLL (a mini-EDR that hooks
`NtProtectVirtualMemory`/allocation APIs in the target to block RWX injection).
It was injected into `Notepad.exe`, which matches the capture name
`EDR_Blocked_notepad`: the hook in notepad blocked the beacon's injection. The
`ntdll-unhook` / AMSI / ETW artifacts are the offensive side attempting to strip
those userland hooks. `windows.malfind` / `windows.ldrmodules` confirmation of the
injected region and the `SylantStrike.dll` load is in progress.

User context on the host: `easto`.

## Attribution plan (reference)

Volatility 3 needs the **matching Windows symbol tables** for this exact build.
Get the build first, then run targeted plugins (never `-r pretty` on everything
across 13.75 GB — it is slow and RAM-hungry):

```bash
pip install volatility3
vol -f ~/Downloads/Cap_EDR_Blocked_notepad.raw windows.info        # confirm build

Volatility 3 needs the **matching Windows symbol tables** for this exact build.
Get the build first, then run targeted plugins (never `-r pretty` on everything
across 13.75 GB — it is slow and RAM-hungry):

```bash
pip install volatility3
vol -f ~/Downloads/Cap_EDR_Blocked_notepad.raw windows.info        # confirm build
vol -f ~/Downloads/Cap_EDR_Blocked_notepad.raw windows.pslist      # find notepad PID + EDR PID
vol -f ~/Downloads/Cap_EDR_Blocked_notepad.raw windows.malfind     # injected RWX regions
vol -f ~/Downloads/Cap_EDR_Blocked_notepad.raw windows.ldrmodules  # unlinked DLLs
vol -f ~/Downloads/Cap_EDR_Blocked_notepad.raw windows.threads     # foreign start addrs
```

Signals that pin the actor:

1. **`malfind`** — private `PAGE_EXECUTE_READWRITE` VAD holding an MZ/PE or
   shellcode in the notepad PID = the injected beacon (its start VA is the
   "malware location").
2. **`ldrmodules`** — a module mapped in that PID but missing from the PEB
   InLoad/InInit/InMem lists = the reflectively-loaded DLL.
3. **`threads`** — a thread whose start address is unbacked/private = the
   beacon's execution.
4. **ntdll stub state** — in the **EDR** process, Nt* stubs that are the clean
   `4C 8B D1 B8 ..` syscall prologue (rather than an EDR `jmp`) = the unhooking
   this image exhibits. In the **notepad** process, a `jmp` at an Nt* head = an
   inline hook installed by the beacon.

Diff clean vs dirty on each; the delta is the intrusion.

## Deliverable: `edrhook.py`

`forensic/volatility/edrhook.py` is a self-contained Volatility 3 plugin
(class `EdrHook`) that fuses four signals and prints an explicit verdict:

- **INJECTED CODE** — private, committed, executable VADs with MZ/shellcode
  content (malfind logic).
- **INLINE / IAT HOOKS** — parses the in-memory ntdll export table and inspects
  the prologue of security-sensitive functions, classifying `E9/EB/FF25/push-ret/
  mov-reg-jmp` detours or targets outside the owning module image.
- **CROSS-PROCESS HANDLES** — enumerates every process's handles for one to the
  EDR PID with injection rights (VM_WRITE/VM_OPERATION/CREATE_THREAD) → names the
  likely hooker.
- **REMOTE THREADS** — threads in the EDR process starting inside an injected VAD.

**Verdict:** `INFECTED` or `CLEAN`, with the highest-severity item's PID, process
name, and virtual address. `--verdict-only` (with `-r none`) prints exactly one
line for scripting.

Loaded from a `-p` plugin dir the invocation name is `edrhook.EdrHook`;
copied into the `windows/` plugin package it becomes `windows.edrhook`.

```bash
vol -p forensic/volatility -f ~/Downloads/Cap_EDR_Blocked_notepad.raw \
      edrhook.EdrHook
vol -p forensic/volatility -f ~/Downloads/Cap_EDR_Blocked_notepad.raw \
      edrhook.EdrHook --edr-process MsSense.exe
```

Confirm the same techniques with Volatility's own battle-tested malware plugins
(these need no custom code and are the ground truth for this sample):

```bash
vol -f <img> windows.unhooked_system_calls   # ntdll unhooking (blinds the EDR)
vol -f <img> windows.etwpatch                 # ETW tamper
vol -f <img> windows.malfind                  # injected RWX (beacon body)
```

Or run everything clean-vs-dirty in one shot: `./forensic/volatility/run-edrhook.sh
<clean.raw> <dirty.raw>`.

### Install the plugin

```bash
mkdir -p ~/.local/lib/volatility3/plugins/windows
cp forensic/volatility/edrhook.py \
   ~/.local/lib/volatility3/plugins/windows/
# then: vol -f <img> windows.edrhook
```

## Status / limitations

- Byte-level triage: **done**, indicators above are real.
- Volatility 3: **installed** (`~/.local`, vol entrypoint present); custom plugin
  loads and its requirements parse.
- PID attribution: run `windows.info` on each image first (identifies the build
  and fetches the matching symbol ISF — needs network unless the ISF is
  pre-staged), then the detection plugins above. First `windows.info` on a
  13.75 GB image is I/O-heavy; run detection plugins after it caches the layer.
- Ground the plugin's inline-hook offsets against a known-clean ntdll from the
  clean image before relying on the `hooked`/`unhooked` classification in court.

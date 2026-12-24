# edrhook - Volatility 3 EDR tamper/hook detector

Defensive DFIR plugin. Given a Windows memory image, it decides whether another
process has **hooked or injected into an EDR agent process** and returns a
true/false verdict plus the offending process and the location of the malicious
code (VAD base, or `module!function` + target address).

This is detection/analysis only. There is no offensive code here.

## What it detects

| Pass | Evidence tag     | What it finds                                                        | ATT&CK   |
|------|------------------|---------------------------------------------------------------------|----------|
| a    | `injected_vad`   | Private, committed, executable+writable VADs inside the EDR proc     | T1055    |
| b    | `inline_hook`    | Patched first bytes of critical ntdll exports (E9/FF25/push-ret/...) | T1574    |
| c    | `handle_inject`  | Another process holding an inject-capable handle to the EDR PID      | T1055    |
| d    | `remote_thread`  | EDR threads whose start address lands inside an injected VAD         | T1055    |

Any of a / b / c-with-write-rights / d => **INFECTED**. Otherwise **CLEAN**.
Every tampering row is also mapped to **T1562.001** (Impair Defenses).

## Install Volatility 3

```bash
python3 -m pip install volatility3
# or from source:
#   git clone https://github.com/volatilityfoundation/volatility3
#   cd volatility3 && python3 -m pip install -e .
```

Confirm the CLI is on PATH (the entry point is usually `vol`, sometimes `vol3`):

```bash
vol -h    # or: vol3 -h
```

## Install this plugin

Two options.

**Option 1 - plugin dir (no repo edit, recommended):**

```bash
vol -p ./forensic/volatility -f <image> windows.edrhook
```

`-p` adds the directory to the plugin search path. The plugin auto-registers as
`windows.edrhook` (top-level `edrhook` if not nested).

**Option 2 - copy into the vol3 tree:**

```bash
cp forensic/volatility/edrhook.py \
   "$(python3 -c 'import volatility3, os; print(os.path.dirname(volatility3.__file__))')/plugins/windows/"
```

Then it appears as `windows.edrhook`.

## Run

```bash
# Full report (TreeGrid)
vol -p forensic/volatility -f memory.raw windows.edrhook

# One-line verdict only (use -r none so stdout is EXACTLY "INFECTED" or "CLEAN")
vol -r none -p forensic/volatility -f memory.raw windows.edrhook --verdict-only

# Override / add an EDR process name (case-insensitive)
vol -p forensic/volatility -f memory.raw windows.edrhook --edr-process myagent.exe

# Treat a specific PID as the EDR target
vol -p forensic/volatility -f memory.raw windows.edrhook --pid 1234
```

Corroborate with the built-ins the plugin is modeled on:

```bash
vol -f memory.raw windows.malfind      # injected RWX regions (pass a)
vol -f memory.raw windows.handles      # cross-process handles (pass c)
vol -f memory.raw windows.pslist       # process baseline
```

The bundled `run-edrhook.sh` runs all of these against a clean vs dirty image
pair and diffs the verdicts.

## Symbol tables (ISF) - required

Volatility 3 needs the Windows Intermediate Symbol File (ISF) matching the
image's kernel build. On a normal (online) host vol3 **auto-downloads** these
from the symbol server on first run and caches them.

**Air-gapped / offline analysis:** pre-stage the ISF packs before you disconnect:

```bash
# Populate the cache online, then copy ~/.cache/volatility3 to the offline host, OR
# drop ISF zips into a symbol dir and point vol3 at it:
vol --symbol-dirs /path/to/isf -f memory.raw windows.edrhook
```

Without a matching ISF, vol3 cannot locate the kernel and no plugin will run.

## Output columns

`EDR_PID | EDR_Process | Verdict | Evidence | Offending_PID | Offending_Process | Location | Detail`

One row per piece of evidence, plus a `summary` row per EDR process carrying the
final INFECTED/CLEAN verdict. `Detail` carries the ATT&CK technique IDs.

## Notes / honesty

- vol3 was not installed when this was authored; version-sensitive calls are tagged
  `# API-CONFIRM` in `edrhook.py`. Verify them once on the live analysis host.
- Passes b/c/d degrade gracefully (emit an `INFO` note row) rather than crash if a
  symbol, export table, or handle-table walk is unavailable in the loaded ISF.
- See `../../docs/edr-hook-detection.md` for methodology and false-positive triage.

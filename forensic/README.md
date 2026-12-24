# forensic — Memory Forensics & Malware Analysis Suite

**This is the "malware analysis tool."** If you're looking for the thing that
analyzes memory captures (`.dmp` / raw) to detect EDR-evasion malware, it lives
here. Native pure-Go, no external forensics runtime required.

## What it does

Detection add-ons built one technique at a time: each attack technique gets a
native Go detector, a Volatility reference plugin, and a docs writeup.

| Technique | MITRE | Detector | CLI |
|-----------|-------|----------|-----|
| Process injection / inline hooking | T1055 / T1562.001 | `memimage/edrhook.go`, `memimage/hooks.go`, `memimage/vad.go` | `forensic memscan`, edrhook path |
| EDRSilencer — WFP-based EDR silencing | T1562.006 | `memimage/edrsilencer.go` (+ `registry.go`, `wfp.go`) | `forensic edrsilencer <img> --clean <baseline>` |

Corroboration passes (build-independent, auto-discovering): `pool.go` (pool-tag
scan), `netscan.go` (`forensic netscan`), `svcscan.go` (`forensic svcscan`).

## Layout

- `memimage/` — native kernel mem-forensics engine: DTB find, page-table xlate,
  EPROCESS walk, VAD/malfind, registry-hive engine, WFP/BFE carve, crash-dump
  layer. This is the core of the analysis tool.
- `memscan/` — byte-level triage indicators.
- `volatility/` — Volatility3 reference plugins (cross-check / thesis repro).
- `evidence.go`, `timeline.go`, `yara.go`, `forensic.go` — evidence collection,
  timeline, YARA, top-level orchestration.
- CLI entry point: `cmd/forensic.go`.
- Docs writeups: `docs/edrsilencer-detection.md`, `docs/edrsilencer/`.

## Image formats

`OpenLayer` auto-detects: flat raw, **Windows full crash dump** (PAGE/DU64),
and **bitmap crash dump** (SDMP/FDMP — currently errors "convert to raw first";
verified bitmap parsing is the one open TODO). DTB hint pulled from the dump
header when the low-stub scan misses.

## Running against a capture

```
forensic edrsilencer <suspect-image> --clean <clean-baseline-image> [--json]
```

Kernel symbols (ISF) auto-located via `findISF()` at
`~/.local/lib/python3.14/site-packages/volatility3/symbols/windows/ntkrnlmp.pdb/*.json.xz`.
The bundled netscan/services tables auto-select by build number; netscan also
self-derives struct offsets when no matching table exists, so no flags/downloads
are needed for corroboration.

**Test captures are stored locally (e.g. `dirty.dmp` /
`clean.dmp`). Do not go hunting for memory captures — he points at the one to
use.**

## Status

EDRSilencer detection: built, tested, proven end-to-end on a real capture
(VERDICT INFECTED, survives clean-baseline suppression). Work lands on branch
`forensic-edrsilencer`.

## Adding the next technique

Pattern: buddy sends a `.md` walkthrough → build native Go detector +
Volatility reference plugin + docs writeup into this tree. Keep tests/vet green.

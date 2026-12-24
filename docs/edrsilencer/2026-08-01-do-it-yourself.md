# Do It Yourself: Detect EDRSilencer From Memory With Only Volatility 3

**Date:** 2026-08-01
**Goal:** reproduce the entire 2026-08-01 result — flag + INFECTED/CLEAN verdict —
using **nothing but stock Volatility 3, `strings`, and one small plugin file.**
No Go, no `zds-core`, no custom forensic engine. Everything here runs on your own box.

---

## What you need

- **Volatility 3** (`pip install volatility3`; CLI is `vol`, sometimes `vol3`).
- `strings` (binutils — already on any Linux; `brew install binutils` on macOS).
- Your captures. Volatility reads Windows full crash dumps (`.dmp`) and raw images
  directly — no conversion.
- Network on first run, so vol3 can auto‑download the kernel symbol table (ISF) for the
  image's build. For air‑gapped work, pre‑stage the ISF and pass `--symbol-dirs`.

That's the whole toolchain. Two routes below: the **60‑second flag check** (route A) and
the **full manual walk** (route B). Route C is the one‑file plugin that automates A+B.

---

## Route A — the 60‑second flag check (just `strings`)

The flag is a fixed UTF‑16LE string. You don't even need Volatility to get a first answer:

```bash
# EDRSilencer's hardcoded provider description — "the flag"
strings -e l dirty.dmp | grep -F 'Microsoft Windows WFP Built-in custom provider.'
strings -e l clean.dmp | grep -F 'Microsoft Windows WFP Built-in custom provider.'
```

Present in the suspect image, absent in the clean baseline → EDRSilencer. On our files:
5 hits in `dirty.dmp`, 0 in `clean.dmp`. Companion strings for extra confidence:

```bash
strings -e l dirty.dmp | grep -F 'Custom Outbound Filter'      # filter display name
strings -e l dirty.dmp | grep -iE '\\Device\\Harddisk.*\.exe'  # silenced binaries' NT paths
```

This is fast and tool‑light, but it's a raw scan of the whole image — it doesn't tie the
string to a specific registry object. Route B does that properly.

---

## Route B — the full manual method (stock Volatility 3 built-ins)

### 1. Confirm the build and find the SYSTEM hive
```bash
vol -f dirty.dmp windows.info                  # confirms OS build, fetches kernel symbols
vol -f dirty.dmp windows.registry.hivelist     # lists loaded hives; note the SYSTEM hive
```

### 2. Go straight to the BFE persistent policy store (the deterministic evidence)
```bash
vol -f dirty.dmp windows.registry.printkey \
  --key "ControlSet001\\Services\\BFE\\Parameters\\Policy\\Persistent\\Filter"
vol -f dirty.dmp windows.registry.printkey \
  --key "ControlSet001\\Services\\BFE\\Parameters\\Policy\\Persistent\\Provider"
```
You'll see GUID‑named entries. The values are NDR‑serialized binary blobs, so read their
meaning out by dumping the SYSTEM hive and string‑searching it:

```bash
vol -f dirty.dmp -o . windows.registry.hivelist --dump      # writes registry.*.hive files
# what's being silenced (NT device path, UTF-16LE):
strings -e l registry.*SYSTEM*.hive | grep -iE '\\Device\\Harddisk.*\.exe'
# tool attribution (the flag + companion):
strings -e l registry.*SYSTEM*.hive | grep -F 'Microsoft Windows WFP Built-in custom provider.'
strings -e l registry.*SYSTEM*.hive | grep -F 'Custom Outbound Filter'
```
Run the same on `clean.dmp` and diff. Clean won't have the attribution strings; dirty will.
On our captures the dirty filters silenced `MsMpEng.exe` (Windows Defender).

### 3. Process picture and timeline (EDRSilencer often exits after planting filters)
```bash
vol -f dirty.dmp windows.pslist     # running processes
vol -f dirty.dmp windows.psscan     # includes exited/unlinked processes
vol -f dirty.dmp windows.pstree     # parent/child + creation-time ordering
```
Order events by **creation time**; don't trust PPID alone (it's spoofable).

### 4. Find the BFE enforcer (the svchost hosting Base Filtering Engine)
```bash
vol -f dirty.dmp windows.svcscan | grep -iE '(^|[[:space:]])BFE([[:space:]]|$)'
```

### 5. Network corroboration
```bash
vol -f dirty.dmp windows.netscan
vol -f dirty.dmp windows.netstat
```
Filter for the silenced process's PID and look at connection **state** — a
`SYN_SENT` / never‑`ESTABLISHED` pattern is the `ALE_AUTH_CONNECT` blocking fingerprint.
Treat this as corroboration, not primary proof.

### Known gotcha
`windows.malware.hollowprocesses` (and anything calling `vadinfo.protect_values`) can look
hung on a 12 GB capture — it's a slow module‑naming loop, not a crash. Scope with `--pid`,
or upgrade Volatility, and sanity‑check on a smaller image first.

---

## Route C — one plugin that automates all of it

Drop the single file `edrsilencer.py` next to your captures (it's in this repo at
`forensic/volatility/edrsilencer.py`; it's a plain Volatility 3 plugin with **no external
dependencies** — copy it out and it runs anywhere vol3 does):

```bash
# full table (GUID, silenced binary, known-EDR flag, attribution, verdict)
vol -p /path/to/plugin/dir -f dirty.dmp edrsilencer.EdrSilencer

# one-line verdict for scripting (prints exactly INFECTED or CLEAN)
vol -r none -p /path/to/plugin/dir -f dirty.dmp edrsilencer.EdrSilencer --verdict-only
```

Or install it into the vol3 tree so it's always available as `windows.edrsilencer`:
```bash
cp edrsilencer.py \
  "$(python3 -c 'import volatility3, os; print(os.path.dirname(volatility3.__file__))')/plugins/windows/"
vol -f dirty.dmp windows.edrsilencer
```

The plugin does exactly Route B steps 2 — resolves `Select\Current`, walks the BFE
persistent store, carves each blob for the flag and the silenced app‑ID path — and prints
the verdict. It's the manual method, made one command. On our files: `dirty.dmp` →
**INFECTED** (2 Defender filters + 1 provider flag), `clean.dmp` → **CLEAN**.

> Requires Volatility 3 ≥ 2.0; verified on **2.28.0**. If you're on a much older vol3 and it
> complains about `VersionRequirement` or `kernel_module_name`, update vol3 — those are the
> current‑API names.

---

## Symbols (ISF) — the one thing that can block you

Volatility needs the Windows symbol table (ISF) matching the image's kernel build. Online,
vol3 auto‑downloads and caches it on first run. Offline:

```bash
# populate the cache online once, copy ~/.cache/volatility3 to the offline host, OR:
vol --symbol-dirs /path/to/isf -f dirty.dmp windows.edrsilencer
```
Without a matching ISF, no plugin can locate the kernel and nothing runs.

---

## Limitation to carry into your methodology

Everything here targets **persistent** (registry‑backed) filters — EDRSilencer's default,
and what your capture has. A dynamic/session‑only run keeps filters in **kernel pool**
only, never the registry, and none of the routes above will see it (Volatility's own
registry plugins share this limit). And a single capture proves **state, not change**: the
block is present and what it targets, not the moment egress stopped. For causality, take
**paired pre/post captures** and diff them.

---

## TL;DR

```bash
# fastest possible answer, no Volatility:
strings -e l suspect.dmp | grep -F 'Microsoft Windows WFP Built-in custom provider.'

# proper, registry-anchored, one command:
vol -r none -p /plugin/dir -f suspect.dmp edrsilencer.EdrSilencer --verdict-only
```

One fixed string is the flag; one stock‑vol3 plugin turns it into a verdict. No custom
forensic engine required at any step.

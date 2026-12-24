# Finding EDRSilencer's Flag and Detecting It With One Volatility Plugin

**Date:** 2026-08-01
**Captures:** `clean.dmp`, `dirty.dmp` (Windows 11 build 26100 / 24H2, full crash dumps, ~12.5 GB each)

*This is the second pass on your EDRSilencer captures. The first pass proved the
technique was recoverable from memory. This pass answers the question you asked:
what is the single definitive marker ("the flag") for this malware, and can it be
detected by a Volatility 3 plugin alone — no custom Go tooling in the loop.*

---

## The short version

- **The flag** — the one deterministic marker that says "EDRSilencer is here" — is
  its hardcoded WFP provider description string, stored UTF‑16LE in the registry:

  ```
  Microsoft Windows WFP Built-in custom provider.
  ```

- We **proved it discriminates**: that string appears **5 times in `dirty.dmp`** and
  **0 times in `clean.dmp`**. A marker that is present in the infected image and absent
  from the clean baseline of the *same host* is a real IOC, not a coincidence.

- We wrote a **single self-contained Volatility 3 plugin** (`edrsilencer.py`, class
  `EdrSilencer`) that finds it and returns a verdict. Verified live on **Volatility 3
  2.28.0**:

  | Capture | Verdict |
  |---|---|
  | `dirty.dmp` | **INFECTED** — 2 filters silencing Defender + 1 provider flag record |
  | `clean.dmp` | **CLEAN** — no false positive |

That's the whole result: one flag, one plugin, one command, clean/dirty proven.

---

## Step 1 — Why this malware has a "flag" at all

EDRSilencer never touches the EDR process. No injection, no hooks, no killed service.
It calls the Windows Filtering Platform (WFP) and adds **BLOCK filters at the
`ALE_AUTH_CONNECT` layer**, keyed to a target binary's application ID (its NT device
path). The EDR keeps running — its outbound telemetry just gets dropped at the network
stack. The process looks perfectly healthy.

The one thing it can't hide: it adds those filters as **persistent** so they survive
reboot. Persistent WFP filters are serialized by the Base Filtering Engine (BFE) into
the SYSTEM registry hive:

```
HKLM\SYSTEM\<ControlSet>\Services\BFE\Parameters\Policy\Persistent\Filter\{GUID}
HKLM\SYSTEM\<ControlSet>\Services\BFE\Parameters\Policy\Persistent\Provider\{GUID}
```

The SYSTEM hive is resident in a memory image, so the whole attack is recoverable from
the capture even though nothing was written to the EDR. Because the tool hardcodes a few
strings into those blobs, there is a fixed byte-signature to hunt — the flag.

## Step 2 — Finding the flag and proving it discriminates

We string-scanned both images for the candidate marker in UTF‑16LE (how it's stored):

```bash
strings -t d -e l dirty.dmp | grep -F 'Microsoft Windows WFP Built-in custom provider.'
strings -t d -e l clean.dmp | grep -F 'Microsoft Windows WFP Built-in custom provider.'
```

Result:

```
dirty.dmp:  5 hits   (first at byte offset 397,058,976)
clean.dmp:  0 hits
```

Present in dirty, absent in clean, same host build → **true IOC**. This is the flag.

Two weaker companion strings ship in the same blobs and are worth knowing:
`"Custom Outbound Filter"` (the filter display name) and `"Microsoft Corporation"` (the
provider name). Clones (FireBlock, EDRSilencer‑BOF) may change these, so treat all three
as **attribution** — strong, but the verdict doesn't hinge on any single one.

The **behavioral half** of the evidence is the app‑ID path: each `Persistent\Filter` blob
embeds, UTF‑16LE, the NT device path of the binary being silenced. If that basename is a
known EDR/AV binary, you know exactly what got silenced.

## Step 3 — The plugin and what it reported

`edrsilencer.py` (class `EdrSilencer`) does, in pure Volatility 3:

1. resolve `HKLM\SYSTEM\Select\Current` → the active control set,
2. walk to `...\Services\BFE\Parameters\Policy\Persistent\{Filter,Provider}`,
3. carve each GUID‑named blob for the flag + companion strings and for the silenced
   binary's `ALE_APP_ID` NT path,
4. render an `INFECTED`/`CLEAN` verdict with the offending GUID, the silenced binary,
   whether it's a known EDR, and the attribution string.

Run against `dirty.dmp` it printed exactly three findings:

```
Filter GUID                              Silenced App-ID Path                                              Known EDR  Attribution                                       Verdict    Key
{a4358291-3d55-4ef3-9880-213a9ffad5bd}   \device\harddiskvolume3\...\4.18.26050.15-0\msmpeng.exe           yes        Custom Outbound Filter                            INFECTED   ...\Persistent\Filter
{3060b28d-711c-41f7-a53e-da72891d63ae}   \device\harddiskvolume3\...\4.18.26050.15-0\msmpeng.exe           yes        Custom Outbound Filter                            INFECTED   ...\Persistent\Filter
{f493bcdf-e2ff-48be-8afa-6801aea3eb0e}   -                                                                 no         Microsoft Windows WFP Built-in custom provider.   INFECTED   ...\Persistent\Provider
```

So: **two BLOCK filters both silencing `MsMpEng.exe` (Windows Defender's engine,
platform 4.18.26050)** plus **one provider record carrying the flag** — all under
`ControlSet001`. Against `clean.dmp` the same plugin printed **CLEAN**.

One command each:

```bash
vol -p forensic/volatility -f dirty.dmp edrsilencer.EdrSilencer          # full table
vol -r none -p forensic/volatility -f dirty.dmp edrsilencer.EdrSilencer --verdict-only   # one line
```

## Step 4 — What we had to fix for current Volatility

The plugin was authored before vol3 2.28 shipped. Two API changes needed correcting,
both now done and verified:

- `PluginRequirement(..., version=(1,0,0))` → **`VersionRequirement(component=HiveList,
  version=(2,0,0))`** (the old requirement type is deprecated and HiveList is now v2).
- `HiveList.list_hives(..., layer_name=...)` → **`list_hives(..., kernel_module_name=...)`**.

After those two edits it loads and runs on stock vol3 2.28.0 with no other changes.

---

## The one honest limitation (put this in the thesis)

The plugin covers **persistent** (registry‑backed) filters. That's EDRSilencer's default
and it's what your capture contains. A dynamic/session‑only run would keep its filters in
**kernel pool** and never write them to the registry — that path is out of scope for a
registry plugin and would need a kernel‑pool WFP scan instead. Also: a single capture
shows **state, not change** — it proves the block is present and what it targets, not the
instant egress stopped. To show causality, take **paired pre/post captures** and diff.

## Bottom line

One fixed string is enough to catch this malware from memory, and it's discriminating
(5× dirty / 0× clean). A single Volatility 3 plugin turns that flag into an INFECTED/CLEAN
verdict that names the silenced binary — no custom Go tool anywhere in the chain. The
companion doc, `2026-08-01-do-it-yourself.md`, shows how to reproduce every bit of this
with nothing but stock Volatility 3, `strings`, and that one plugin file.

# Detecting EDRSilencer From a Memory Capture — How It Worked

*A walk-through of how an automated memory-forensics engine took your two captures
(`clean.dmp` and `dirty.dmp`) and proved, from memory alone, that EDRSilencer planted
persistent WFP filters to silence an EDR — plus exactly what it found.*

---

## The result first

| Capture | Verdict | Policy blobs scanned | What it found |
|---|---|---|---|
| `clean.dmp` | **CLEAN — 0 findings** | 11 | nothing malicious in the WFP policy store |
| `dirty.dmp` | **INFECTED — 3 findings** | 14 | 2 persistent WFP filters silencing Windows Defender + 1 EDRSilencer provider record |

The clean image came back clean (no false positives) and the dirty image had **exactly three
more policy blobs** than the clean one — the three planted objects. That difference *is* the
attack, sitting in the registry.

The three findings in `dirty.dmp`:

```
silences \Device\HarddiskVolume3\...\Windows Defender\Platform\4.18.26050.15-0\MsMpEng.exe  [known EDR]
  attribution: "Custom Outbound Filter"
  HKLM\SYSTEM\ControlSet001\Services\BFE\Parameters\Policy\Persistent\Filter\{a4358291-...}   [T1562.006]

silences ...\MsMpEng.exe  [known EDR]
  attribution: "Custom Outbound Filter"
  HKLM\SYSTEM\...\Persistent\Filter\{3060b28d-...}   [T1562.006]

EDRSilencer provider record
  attribution: "Microsoft Windows WFP Built-in custom provider."
  HKLM\SYSTEM\...\Persistent\Provider\{f493bcdf-...}   [T1562.006]
```

---

## What EDRSilencer actually does (so the detection makes sense)

EDRSilencer doesn't touch the EDR's process — no injection, no hooks, no killed services.
It calls the Windows Filtering Platform (WFP) and adds **BLOCK filters at the
`ALE_AUTH_CONNECT` layers**, keyed to a target binary's **application ID** (its NT device
path). The EDR keeps running; its outbound telemetry just gets dropped at the network stack.
Quiet, and it leaves the process itself looking perfectly healthy.

The one thing it *can't* hide: EDRSilencer adds its filters as **persistent** (so they survive
reboot). Persistent WFP filters are serialized by the Base Filtering Engine into the registry:

```
HKLM\SYSTEM\<ControlSet>\Services\BFE\Parameters\Policy\Persistent\Filter\{GUID}
```

That store lives in the SYSTEM hive — which is present in a memory image. So the attack is
recoverable from the capture even though nothing was written to the EDR's memory.

---

## How the engine got there, step by step

**1. It read the `.dmp` correctly.** These are Windows *full crash dumps*, not flat raw images
— physical memory is stored in runs behind a header, so a naive tool reads the wrong bytes.
The engine detected the crash-dump format, built a physical→file map from the header, and
pulled the page-table base straight out of the dump header. (Output: `image format:
crashdump-full`.)

**2. It bootstrapped the kernel with no hardcoded offsets.** Found the directory-table base
and the kernel image, self-validated against the process list. All struct offsets came from
the kernel symbol file, so it stays correct across Windows patch levels.

**3. It parsed the registry natively — from memory.** A pure in-memory registry-hive engine
walked the loaded-hive list to the SYSTEM hive, resolved the active control set, translated
registry *cell indices* to memory, and read down to:
`...\Services\BFE\Parameters\Policy\Persistent`.

**4. It carved the WFP policy blobs.** Each filter under `Persistent\Filter` is a GUID-named
binary blob. The engine pulled two signals out of them:
   - the **silenced target's NT device path** embedded in the app-ID condition — here,
     `MsMpEng.exe` (Windows Defender's engine), cross-checked against a known-EDR list, and
   - EDRSilencer's **hardcoded strings** — `"Custom Outbound Filter"` and, on the provider
     record, `"Microsoft Windows WFP Built-in custom provider."` These are near-zero-false-
     positive tool attribution.

**5. It ran a clean-vs-dirty comparison.** Feeding the clean capture as a baseline suppresses
any WFP policy that legitimately exists on the host. The Defender-silencing filters survived
that suppression — proving they were *added*, not pre-existing.

**6. It corroborated with two more native passes.**
   - **Service table** — scanned `services.exe` memory and located the exact `svchost.exe`
     hosting **BFE (PID 2720)**, the process enforcing these filters.
   - **Network endpoints** — pool-scanned the image and recovered the live TCP/UDP endpoints
     (277 in clean, 205 in dirty) with their owning process and connection state, looking for
     the `SYN_SENT`-stuck connections that betray active `ALE_AUTH_CONNECT` blocking.

**7. It rendered a verdict:** `INFECTED (3 findings)` for dirty, `CLEAN (0)` for clean.

---

## One honest limitation worth stating in your thesis

A single capture shows a **state**, not a **change**. The engine proves the blocking filter is
*present* and *what it targets* — deterministically, from the registry. It does **not**, from
one snapshot, prove the moment egress stopped. In these captures no connections were caught
frozen in `SYN_SENT` (that's a split-second condition). To show causality — "telemetry was
flowing, then it wasn't" — you want **paired captures**, one before EDRSilencer runs and one
after. That upgrades the finding from "the block is present" to "the block provably changed
behavior." Everything a single snapshot can show, it showed.

---

## Bottom line

From two memory images and nothing else, the engine deterministically recovered the
EDRSilencer filters out of the BFE registry policy store, named the silenced binary (Windows
Defender), attributed the tool by its own hardcoded strings, cleared the clean image with no
false positive, and pointed at the enforcing service — the full chain, INFECTED vs CLEAN, in
one command each.

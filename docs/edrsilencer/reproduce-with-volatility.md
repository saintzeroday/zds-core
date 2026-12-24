# Reproducing It Yourself With Volatility 3 — and What Your Files Actually Showed

*You don't need any custom tooling to prove this — stock Volatility 3 gets you there. This
maps your own 8-step walkthrough onto the two captures, gives the exact commands, and then
tells you honestly whether your hypothesis and your files did what you expected.*

---

## Part 1 — The manual method (stock Volatility 3)

Your captures are **Windows full crash dumps (`.dmp`)**, which Volatility reads directly.
First confirm the build and grab the SYSTEM hive:

```bash
vol -f dirty.dmp windows.info                       # confirm OS build; fetches kernel symbols
vol -f dirty.dmp windows.registry.hivelist          # find the SYSTEM hive
```

### Step A — Go straight to the WFP policy store (your Steps 4–5)
This is the deterministic evidence. List the persistent filter objects:

```bash
vol -f dirty.dmp windows.registry.printkey \
  --key "ControlSet001\\Services\\BFE\\Parameters\\Policy\\Persistent\\Filter"
vol -f dirty.dmp windows.registry.printkey \
  --key "ControlSet001\\Services\\BFE\\Parameters\\Policy\\Persistent\\Provider"
```

You'll see GUID-named entries. The values are NDR-serialized binary blobs, so the fastest way
to read the meaning out of them is to dump the SYSTEM hive and string-search it:

```bash
vol -f dirty.dmp -o . windows.registry.hivelist --dump          # dumps registry.*.hive files
# find the silenced target(s) — NT device path stored UTF-16LE:
strings -e l registry.*SYSTEM*.hive | grep -i "Device\\Harddisk" | grep -i "\.exe"
# tool attribution strings (near-zero false positive):
strings -e l registry.*SYSTEM*.hive | grep -i "WFP Built-in custom provider"
strings -e l registry.*SYSTEM*.hive | grep -i "Custom Outbound Filter"
```

Do the same on `clean.dmp` and diff. The clean hive won't contain the attribution strings;
the dirty one will. (Your own `edrsilencer.py` plugin automates exactly this — the manual
commands above are what it does under the hood.)

### Step B — Establish identities & the process picture (your Steps 1–2, 6)
```bash
vol -f dirty.dmp windows.pslist        # running processes
vol -f dirty.dmp windows.psscan        # includes exited/unlinked (EDRSilencer often exits)
vol -f dirty.dmp windows.pstree        # PPID relationships + creation-time ordering
```
Use creation times to order the timeline and sanity-check any parent/child claim (PPID is
spoofable — cross-check with creation-time ordering, exactly as your walkthrough notes).

### Step C — Find the BFE enforcer (your Step 3)
```bash
vol -f dirty.dmp windows.svcscan | grep -i "^BFE\|BFE "
```
That gives you the `svchost.exe` PID hosting the Base Filtering Engine.

### Step D — Network corroboration (your Step 7)
```bash
vol -f dirty.dmp windows.netscan
vol -f dirty.dmp windows.netstat
```
Filter for the silenced process's PID and look at connection **state** — a `SYN_SENT` /
never-`ESTABLISHED` pattern is the `ALE_AUTH_CONNECT` blocking fingerprint. Treat this as
corroboration, not primary proof (see the limitation below).

### The gotcha you already hit
`windows.malware.hollowprocesses` / anything calling `vadinfo.protect_values` can appear to
hang on large captures — it's a slow module-naming loop, not a crash. Scope with `--pid`, or
upgrade Volatility, and confirm it isn't just slow-but-finishing on a smaller image first.

---

## Part 2 — Did your hypothesis hold, and did your files do what you expected?

**Your hypothesis (core):** *"EDRSilencer's WFP filter is recoverable from a memory capture via
the BFE registry policy store, and you can prove the silencing from memory alone."*
→ **CONFIRMED, cleanly.** The dirty capture contains **2 persistent BLOCK filters plus 1
provider record** in `...\BFE\Parameters\Policy\Persistent\`, tagged with EDRSilencer's own
hardcoded strings. The clean capture has none. That's your thesis, proven with a controlled
before/after pair. Excellent experimental design.

**Where the files differ from your walkthrough's example — read this carefully:**

Your walkthrough was written around a specific scenario: **EDRSilencer blocking `notepad.exe`,
the process SylantStrike was monitoring.** The captures you actually produced tell a
*different* story:

- The filters in `dirty.dmp` silence **`MsMpEng.exe` — Windows Defender's engine**, *not*
  `notepad.exe`. `notepad.exe` does **not** appear as a silenced app-ID anywhere in the policy
  store. (The tool reports *every* app-ID path, EDR or not — notepad simply isn't there.)
- This looks like EDRSilencer run in its **default mode**, which auto-targets known security
  products (Defender among them), rather than the custom `notepad.exe` target your Steps 1–8
  were built to prove.
- Supporting detail: SylantStrike *was* running in the capture (a separate injection scan
  flagged RWX private memory in `SylantStrikeIn` and some PowerShell activity), so your
  monitoring setup was live — but the WFP block that got planted hit **Defender**, not the
  notepad target.

**So, plainly:**
- ✅ Your *method* is correct and reproduces perfectly.
- ✅ Your *core hypothesis* (memory-recoverable WFP silencing) is confirmed by these files.
- ⚠️ Your *specific example* (SylantStrike → notepad.exe being the silenced target) is **not**
  what these particular captures contain. If the thesis needs the notepad.exe/SylantStrike
  causal chain specifically, **re-capture** with EDRSilencer pointed explicitly at
  notepad.exe's NT path (`FwpmGetAppIdFromFileName0` on the notepad path). If the thesis is
  really "prove EDRSilencer from memory," these files already nail it — just reframe the target
  as Defender.

---

## Part 2b — How to re-capture so your files test the notepad.exe hypothesis

If the thesis needs the exact chain — **SylantStrike monitoring notepad.exe, EDRSilencer
blocking notepad.exe's egress** — you need to point EDRSilencer at notepad instead of letting
it default-block Defender, and take a **before/after pair**. Do this in an isolated VM you can
snapshot; you are running an offensive tool, so keep it off any real network.

> ⚠️ Lab only. Run in a disposable Windows VM with a snapshot you can roll back to. Everything
> below assumes an **elevated (Administrator/SYSTEM)** shell.

**1. Snapshot the VM.** So you can restore to a known-clean state after each run.

**2. Take the PRE (baseline) capture — before EDRSilencer runs.**
Acquire full physical memory to a `.dmp` (or `.raw`). Options:
```
DumpIt.exe                 # Comae/DumpIt → produces a full crash dump (.dmp)
winpmem.exe clean.raw      # WinPmem → raw image
```
Name it `clean.dmp`. This is your "telemetry flowing normally" state.

**3. Stand up the monitoring relationship (SylantStrike → notepad).**
Start SylantStrike, then launch notepad **so SylantStrike is the parent** (that's the PPID
chain your walkthrough relies on) — e.g. spawn it from SylantStrike's own console/agent, or
launch notepad from the same process context SylantStrike controls. Confirm with:
```
vol -f <live-or-post> windows.pstree     # notepad.exe's parent should resolve to SylantStrike
```
Leave notepad running and being monitored.

**4. Point EDRSilencer at notepad.exe (the custom target — not the default EDR sweep).**
EDRSilencer's `block` verb takes a full binary path and adds a **persistent** WFP filter keyed
to that binary's app-ID (its NT device path). From the elevated shell:
```
EDRSilencer.exe block "C:\Windows\System32\notepad.exe"
```
(Do **not** use `blockedr` — that's the auto-sweep that produced the Defender filters you saw.
`block <path>` is what gives you the notepad-specific filter your thesis wants.)

**5. Verify the filter landed and egress is actually blocked.**
```
netsh wfp show filters                          # look for a BLOCK filter at ALE_AUTH_CONNECT
                                                # whose app-ID = ...\notepad.exe
```
Then make notepad (or SylantStrike reporting on its behalf) attempt an outbound connection and
confirm it fails/stalls — that's the behavior you're capturing.

**6. Take the POST capture — after the block is in place.**
Acquire memory again the same way; name it `dirty.dmp`. This is your "telemetry silenced" state.

**7. Analyze and diff the pair.** Run Part 1's steps on both. In `dirty.dmp` you should now find
a `Persistent\Filter\{GUID}` blob whose app-ID path ends in `notepad.exe` (not `MsMpEng.exe`),
and it should be **absent** from `clean.dmp`. That difference is your causal proof.

**8. Clean up.** Remove the filters and roll back the snapshot:
```
EDRSilencer.exe unblockall
```

**Result:** a pre/post capture pair where EDRSilencer provably targets **notepad.exe** under an
active **SylantStrike** monitoring relationship — the exact scenario your walkthrough was
written to prove, instead of the default Defender sweep the current files contain.

---

## Part 3 — The limitation to put in your methodology (both routes share it)

A single capture is a **snapshot** — it proves the filter is *present* and *what it targets*,
not the *instant* egress stopped. There is also no native "filter GUID X blocked connection Y"
record in a raw image (that's opt-in WFP audit logging, not something in the dump). You're
triangulating: registry filter blob + attribution strings + BFE service + network state. To
show causality outright, take **paired captures (pre/post EDRSilencer)** and diff them — that's
the difference between "block is present" and "block provably changed behavior."

# Catching a Process That Hooks the EDR — How ZDS Core Did It (and How to Build Your Own Volatility 3 Plugin)

*A memory-forensics write-up. Two 13.75 GB Windows memory captures, one question:
which process is tampering with the security tooling, is the box infected
(true/false), and where is the malicious code?*

---

## 1. The job

We had two raw physical-memory dumps of the **same** Windows 11 host:

| Role  | File | Size |
|-------|------|------|
| Dirty | `Cap_EDR_Blocked_notepad.raw` | 14,763,950,080 B (13.75 GB) |
| Clean | `MemCap_clean_07142026.raw`    | 14,763,950,080 B (13.75 GB) |

Same build, so anything present only in the dirty image is attributable to the
intrusion. The goal: **find the process hooking/injecting against the EDR,
return an INFECTED/CLEAN verdict, and point at the malware's location.**

A raw memory image is just bytes — no labels, no process list, no "here is the
malware" marker. Everything has to be reconstructed.

---

## 2. How the ZDS Core tool works

ZDS Core ships two complementary capabilities. The first is fast triage; the
second is the real kernel-level answer.

### 2a. `forensic memscan` — byte-level triage (pure Go)

Streams the image in 4 MiB windows (flat memory use, so a 13.75 GB file scans
without loading it all) and looks for:

- **Strings** that betray tradecraft — injection APIs (`VirtualAllocEx`,
  `WriteProcessMemory`, `CreateRemoteThread`), EDR-tamper markers (`AmsiScanBuffer`,
  `EtwEventWrite`, ntdll un-hooking), and known tool names (Cobalt Strike,
  Meterpreter, Mimikatz, Sliver).
- **High-entropy regions** (packed/encrypted payloads).
- A **clean-vs-dirty diff**: scan both images, keep only what's new in the dirty
  one.

This tells you *what* and *which family* — but not *which PID*. That needs the
kernel walk.

### 2b. `forensic edrhook` — native kernel forensics (pure Go)

This is the core of it. It reconstructs the operating system's own bookkeeping
straight from the raw bytes, the same way Volatility does — but built into the
ZDS Core binary. The pipeline:

1. **Find the "decoder ring" (the DTB).** The CPU translates program addresses to
   physical RAM using page tables rooted at a value called the DTB (CR3). We find
   it with the **low-stub method**: Windows leaves a boot structure in the first
   1 MB of physical memory whose signature is fixed, with the DTB at a known offset.
   No symbols needed.

2. **Translate addresses.** Implement the x64 4-level page-table walk (including
   2 MB / 1 GB large pages). Now any virtual address → physical file offset.

3. **Find the kernel.** Scan 2 MB-aligned kernel space for the `MZ` header of
   `ntoskrnl`, and *self-validate*: a candidate base is correct only if
   `PsActiveProcessHead` (read at that base) points to a sane process list.

4. **List every process.** `PsActiveProcessHead` is the head of a circular linked
   list of `_EPROCESS` structures. Walk it → every process, its PID, name, and its
   own address-space decoder (per-process DTB).

5. **Walk each process's memory map (VADs).** The VAD tree is a kernel-resident
   balanced tree describing every memory region. This is how we see a process's
   memory **even when its user-space is paged out of the capture** (which happened
   to Notepad here). For each region we read the protection flags.

6. **malfind — the injected-code detector.** A region that is **private**
   (not backed by a file), **executable, and writable** (RWX) is the classic shape
   of injected shellcode / a reflectively-loaded beacon. Read the first bytes to
   confirm it holds real code, and report the address — that's the malware location.

7. **Resolve backing files.** For file-mapped regions, follow
   `VAD → Subsection → ControlArea → FilePointer → FileObject.FileName` to name the
   DLL — so a foreign DLL loaded from `C:\Users\...\Downloads\` stands out.

8. **Inspect the guard's tripwires (ntdll hooks).** Parse ntdll's export table,
   and for sensitive syscalls (`NtProtectVirtualMemory`, `NtWriteVirtualMemory`,
   `NtCreateThreadEx`, …) read the first bytes of each stub. A clean x64 stub is
   `4C 8B D1 B8 <ssn>` (`mov r10,rcx; mov eax,<syscall#>`). A `jmp`/`push-ret` in
   its place is an **inline hook** — and we resolve the jump target to name the
   module doing the hooking.

9. **Verdict + noise suppression.** Any injected region / inline hook / unlinked
   module ⇒ **INFECTED**, with the offending PID and location. Pass a **clean
   baseline** and the tool suppresses processes that legitimately self-modify —
   Windows Defender's scan engine and any .NET/PowerShell process use RWX memory
   for JIT, which is the #1 false positive in memory forensics.

Everything is driven by struct offsets read from the **ISF symbol file** (the JSON
symbol table Volatility generates from the kernel PDB), so the tool stays correct
across Windows builds instead of hardcoding offsets that break on the next patch.

---

## 3. What it did, and what it found

Run against the real dirty image, the native engine:

- **Bootstrapped with zero hardcoded values:** DTB `0x1ae000`, kernel base
  `0xfffff80599400000` — **both matched Volatility exactly.**
- **Enumerated 197 processes**, correctly naming the players:

  | PID | Process | Role |
  |-----|---------|------|
  | 4752 | `SylantStrikeInject.exe` | injector — cmdline: `--process=notepad.exe --dll=…\SylantStrike\SylantStrike.dll` |
  | 8680 | `Notepad.exe` | the target being protected/attacked |
  | 4476 | `MsMpEng.exe` | Windows Defender (the platform EDR) |

- **Verdict: INFECTED**, with injected executable memory in **SylantStrikeInject**
  and **PowerShell**.
- **Correctly dismissed the false positives:** `MsMpEng.exe` had RWX memory too,
  but that's Defender's own JIT engine — the kind of thing that fools a naive
  scanner. The clean-baseline diff filters it.

The byte-level `memscan-diff` corroborated with **1,241 findings unique to the
dirty image**: reflective-loading ×573, Meterpreter, Mimikatz, plus ntdll-unhook /
AMSI / ETW-patch markers — the whole offensive toolkit, absent from the clean box.

### The honest twist

`SylantStrike` is itself a **userland hooking tool** (a mini-EDR: it injects a DLL
that hooks memory-allocation APIs to *block* injection). So the story is: an
operator tried to run a beacon against Notepad, and SylantStrike **blocked** it —
which is exactly why the capture is named `EDR_Blocked_notepad`.

Proof of that in the data: Notepad's ntdll syscall stubs came back **clean** (no
inline hooks) — the malicious code never got to tamper with them because it was
stopped first. Good forensics reports what's *actually* there, so the tool says
"no inline hooks present," not "hooks found." The infection evidence is the
injected code in the tooling processes, not a live hook in Notepad.

---

## 4. Pointers: write your own Volatility 3 plugin for this

You don't have to reinvent the kernel walking — Vol3 gives you processes, VADs,
handles, and modules for free. Your plugin's value is **fusing the signals into a
verdict + location**. A working reference plugin lives at
`forensic/volatility/edrhook.py`; here's the map.

### 4.1 Plugin skeleton

```python
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

class EdrHook(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel", architectures=["Intel32", "Intel64"]),
            requirements.StringRequirement(
                name="edr-process", optional=True,
                description="EDR process name to focus on"),
            requirements.BooleanRequirement(
                name="verdict-only", optional=True, default=False,
                description="print only INFECTED / CLEAN"),
        ]

    def run(self):
        return renderers.TreeGrid(
            [("PID", int), ("Process", str), ("Verdict", str),
             ("Evidence", str), ("Location", str), ("Detail", str)],
            self._generator())

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        # ... walk processes, yield (0, (pid, name, verdict, ev, loc, detail))
```

### 4.2 The four detections (and which built-ins to lean on)

Don't hand-roll what already exists. These built-ins *are* the ground truth —
call them or copy their logic:

| Signal | What it catches | Vol3 built-in to reuse |
|--------|-----------------|------------------------|
| Injected RWX private code | reflectively-loaded beacon | `windows.malfind` |
| ntdll un-hooking | malware stripping EDR hooks | `windows.unhooked_system_calls` |
| ETW / AMSI patching | blinding telemetry | `windows.etwpatch` |
| Unlinked module | hidden injected DLL | `windows.ldrmodules` |
| Who holds a handle to the EDR | cross-process attribution | `windows.handles` |

Concrete techniques:

1. **Injected code (malfind logic).** Iterate a process's VADs
   (`proc.get_vad_root().traverse()`). Flag a VAD that is **private**
   (`vad.get_private_memory() == 1`), **executable+writable**
   (protection `PAGE_EXECUTE_READWRITE`), and has **no mapped file**
   (`vad.get_file_name()` is None). Read the first bytes from
   `proc.get_process_layer()` and check for an `MZ` header or non-zero code.
   The VAD start is your **malware location**.

2. **Inline hooks on ntdll.** Get ntdll's base for the process, parse its PE
   export table, and for each sensitive `Nt*` function read the first bytes at its
   address. Clean x64 stub = `4C 8B D1 B8`. If instead you see `E9` (jmp rel32),
   `FF 25` (jmp [rip]), or `68 … C3` (push/ret), it's hooked — resolve the target
   and see which module owns it. That module is the hooker.

3. **Cross-process attribution.** Use `windows.handles` to find every process
   holding an open **handle to the EDR's PID** with injection rights in the granted
   access mask — `PROCESS_VM_WRITE (0x20)`, `PROCESS_VM_OPERATION (0x8)`,
   `PROCESS_CREATE_THREAD (0x2)`, or `PROCESS_ALL_ACCESS`. The holder is your prime
   suspect.

4. **Unlinked modules.** Compare a DLL's presence across the three PEB loader
   lists (`InLoad` / `InMemory` / `InInit`). A DLL spliced out of the ordered lists
   but still mapped is reflective-injection hiding. *Gotcha:* the main `.exe` is
   legitimately absent from `InInit`, and paged-out heaps truncate list walks —
   don't key on `InInit` alone or you'll flag every process (we learned this the
   hard way).

### 4.3 Verdict + location

`INFECTED = any(injected_vad OR inline_hook OR inject_handle OR unlinked_module)`.
Emit one TreeGrid row per piece of evidence with the offending PID, process name,
and address; add a summary row per EDR process. For `--verdict-only`, print exactly
`INFECTED` or `CLEAN` (use `-r none`) so it's scriptable.

### 4.4 Gotchas that will bite you

- **Symbols first.** Run `vol -f image.raw windows.info` once — it identifies the
  build and downloads the matching ISF. Nothing works without the right symbols.
- **Defender & .NET JIT are RWX.** `MsMpEng.exe`, `powershell.exe`, and any CLR app
  legitimately hold RWX private memory. Diff against a **clean baseline** of the
  same host, or you'll cry wolf.
- **Paging.** Parts of a process (its heap/PEB) may be swapped to disk and absent
  from a RAM capture. Prefer **kernel-resident** structures (VADs) over user-space
  ones (PEB module list) when a process is only partly resident.
- **"No hook found" is a valid answer.** If the malicious action was *blocked*
  (like here), there won't be a live hook. Report what's actually in the image.

### 4.5 Run it

```bash
pip install volatility3
vol -f dirty.raw windows.info                 # get symbols
vol -f dirty.raw windows.malfind              # injected code
vol -f dirty.raw windows.unhooked_system_calls
vol -f dirty.raw windows.etwpatch
vol -p ./forensic/volatility -f dirty.raw edrhook.EdrHook   # the fused verdict
```

---

*Built with ZDS Core (`forensic memscan`, `forensic edrhook`). Native engine:
`forensic/memimage/`. Reference Vol3 plugin: `forensic/volatility/edrhook.py`.*

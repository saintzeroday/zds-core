# Detecting a Process That Hooks/Injects an EDR - Memory Forensics Methodology

Defensive DFIR writeup for the `windows.edrhook` Volatility 3 plugin
(`forensic/volatility/edrhook.py`). Detection and analysis only.

## Problem statement

An attacker who lands on an endpoint frequently tries to blind or subvert the
EDR agent so their subsequent actions go unreported. The two dominant techniques
are (1) **hooking** the EDR's userland API calls so telemetry is filtered or
suppressed, and (2) **injecting** code into the EDR process to run inside a
trusted, often protected, context. This tool answers a single operational
question against a memory image: *has any process hooked or injected into the
EDR process - true or false - and if so, who and where?*

## What "a process hooking the EDR" looks like in memory

There are four observable footprints. Each maps to a plugin pass.

### 1. Injected code stubs (VAD anomalies) - pass (a)

Manual-mapped / reflectively loaded payloads and shellcode live in **private,
committed VADs marked executable+writable** (`PAGE_EXECUTE_READWRITE` or
`PAGE_EXECUTE_WRITECOPY`) with **no backing image file**. A legitimately loaded
DLL is a file-backed image section and is not writable+executable at once. So a
private RWX region inside the EDR process is the canonical malfind signal.

The plugin walks the EDR process VAD tree, keeps regions that are both
executable and writable AND private (via `get_private_memory()` / absence of a
mapped file name), and reports the VAD base as the malware location. As a bonus
it reads the first 64 bytes and flags an `MZ` header (a mapped PE) or a known
shellcode prologue (`cld`, `pushad`, `push ebp;mov ebp,esp`, GetPC `call $+5`,
x64 `sub rsp`/`mov [rsp],rbx`).

### 2. Inline / IAT hooks on ntdll exports - pass (b)

Userland hooking rewrites the **first bytes of a hot API function** so control
jumps to attacker code before the real function runs. Targets that matter for an
EDR are the ntdll syscall stubs the agent uses to observe the system:
`NtProtectVirtualMemory`, `NtWriteVirtualMemory`, `NtReadVirtualMemory`,
`NtCreateThreadEx`, `NtQueueApcThread`, `NtMapViewOfSection`, `NtOpenProcess`.

The plugin resolves each export by walking the in-memory PE export directory of
`ntdll.dll` inside the EDR process (manual struct parse over the process layer,
so it does not depend on symbols), reads the first 16 bytes, and classifies:

- `E9 xx xx xx xx` - relative near jmp; computes the target and flags it,
  especially if the target lands **outside ntdll's image range**.
- `EB xx` - short jmp landing outside the module.
- `FF 25 xx xx xx xx` - absolute indirect jmp via pointer (`jmp [rip+disp]`).
- `68 xx xx xx xx C3` - `push imm32; ret` trampoline.
- `48/49 B8.. imm64 ; FF E0` - `mov r64, imm64; jmp reg`.

A jump whose target falls outside the owning module is the strongest single
signal: legitimate code inside ntdll does not trampoline out to private memory.
Reported location is `ntdll.dll!<Func>` plus the resolved target address.

> Honest limit: a **raw byte-level scanner** over the flat image cannot tell you
> which process a given page belongs to, cannot resolve an export to a virtual
> address, and cannot follow a rip-relative pointer in the right address space.
> Volatility reconstructs the per-process address space (`add_process_layer()`),
> the loaded-module list, and the PE headers - which is why this is a vol3
> plugin, not a `grep`/YARA sweep. YARA/entropy carving is complementary (it
> finds *candidate* bytes fast); vol3 tells you *whose* memory and *what* symbol.

### 3. Cross-process handles with inject rights - pass (c)

Before a process can write into or start a thread in the EDR, it typically holds
an open **handle to the EDR process** with injection-capable access. The plugin
enumerates every process's handle table (reusing vol3's `windows.handles`
plumbing: object type map + header cookie + handle-table walk), finds
`Process`-type handles whose target is the EDR PID, and inspects `GrantedAccess`:

- `PROCESS_VM_WRITE` (0x20), `PROCESS_VM_OPERATION` (0x08),
  `PROCESS_CREATE_THREAD` (0x02), or `PROCESS_ALL_ACCESS` (0x1FFFFF) -> the
  holder can inject; reported as `handle_inject` and the holder PID/name is the
  candidate hooker.
- Read-only handles are reported as `handle_open` / `SUSPECT` (context, not a
  verdict trigger).

### 4. Remote threads - pass (d)

Injected code has to run. A **thread inside the EDR process whose start address
falls inside one of the injected VADs** from pass (a) is direct evidence of
remote-thread execution (`CreateRemoteThread` / `NtCreateThreadEx` /
queued APC). The plugin walks `_ETHREAD.ThreadListHead` and checks
`Win32StartAddress` against the injected ranges.

## Verdict logic

```
INFECTED  if  (a) any injected VAD
          or  (b) any inline hook
          or  (c) any handle with write/inject rights
          or  (d) any remote thread in an injected VAD
CLEAN     otherwise
```

`--verdict-only` (with `-r none`) prints exactly `INFECTED` or `CLEAN`. Exit code
is 0 in both cases; the verdict is in stdout, not the exit status.

## ATT&CK mapping

| Technique  | Name                                            | Passes        |
|------------|-------------------------------------------------|---------------|
| T1055      | Process Injection                               | a, c, d       |
| T1574      | Hijack Execution Flow                           | b             |
| T1562.001  | Impair Defenses: Disable/Modify Tools           | a, b, c (any tamper of the EDR) |

## Running against the two 13.75 GB samples (clean vs dirty)

The intended workflow is a **baseline diff**: a known-clean image and a suspect
("dirty") image of the same build, compared verdict-to-verdict.

```bash
forensic/volatility/run-edrhook.sh /evidence/clean.raw /evidence/dirty.raw
```

For each image the runner executes `windows.pslist`, `windows.malfind`,
`windows.handles`, and `windows.edrhook`, writes them under `runs/`, then diffs
the two `edrhook` verdicts and prints which image is INFECTED and the offending
process.

Performance / capacity notes for 13.75 GB raw images:
- Volatility 3 **streams** the image through layers; it does not load 13.75 GB
  into RAM. Steady-state RSS is typically a few hundred MB to low GBs.
- Ensure the **symbol ISF is cached** first (see README) - the first run may
  otherwise stall on a symbol download.
- Provide enough **scratch/disk** for the `runs/` outputs and any dumps; put
  images on fast storage (NVMe/SSD) - I/O dominates wall-clock on large raws.
- Run passes you care about; `windows.malfind` and `windows.handles` are the
  heaviest corroborating passes and are worth running alongside `edrhook`.
- First run per image pays a one-time cost to build the kernel/layer caches.

## Known false-positive sources (triage before declaring compromise)

- **JIT compilers / .NET CLR / browsers (V8, JVM)**: legitimately allocate
  private RWX regions for generated code. An EDR agent embedding a scripting or
  .NET runtime can therefore show `injected_vad` benignly. Triage: is the region
  tiny and shellcode-shaped, or a large JIT arena? Does a module claim it?
- **Self-protecting AV/EDR**: several EDRs *intentionally* hook ntdll in every
  process (including their own) to observe syscalls. A hook whose target lands
  **inside a legitimately loaded vendor DLL** is likely self-instrumentation, not
  an attack. The plugin flags "outside module" specifically to separate these -
  confirm the target address belongs to the vendor's signed module.
- **Legitimate handles**: management tooling, the SCM, and debuggers hold process
  handles. `handle_open` (read-only) is context; only write/inject rights trip
  the verdict, and even those warrant confirming the holder's legitimacy.
- **Hotpatching / Microsoft hotpatch**: OS hotpatch can introduce jmps in code.
  Corroborate the target module and signature.

Always corroborate an `edrhook` verdict with `windows.malfind`,
`windows.handles`, module signing status, and the process's parentage/timeline
before calling an incident.

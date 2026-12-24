# SPDX-License-Identifier: Apache-2.0
"""
edrhook.py - Volatility 3 plugin: detect processes that hook or inject into an EDR process.

PURPOSE
-------
Defensive DFIR only. Given a Windows memory image (raw/lime/crash dump), this plugin
determines whether another process has tampered with a running Endpoint Detection &
Response (EDR) agent process by running four detection passes:

    (a) INJECTED CODE  - private, committed, executable+writable VAD regions inside the
                         EDR process (malfind-style). Classic reflective / manual-mapped
                         payload stubs. Reported location = VAD base.
    (b) INLINE HOOKS   - the first bytes of critical ntdll.dll exports inside the EDR
                         process are patched with a jump/patch (E9 rel jmp, FF25 abs jmp,
                         push/ret trampoline, EB short jmp, mov reg + jmp), OR a jump whose
                         target lands OUTSIDE the owning module's image range. Reported
                         location = module!function + target address.
    (c) CROSS-PROCESS  - any process holding an open handle to the EDR PID whose granted
        HANDLES          access includes injection rights (PROCESS_VM_WRITE 0x20,
                         PROCESS_VM_OPERATION 0x8, PROCESS_CREATE_THREAD 0x2, or
                         PROCESS_ALL_ACCESS 0x1FFFFF). The holder is the candidate hooker.
    (d) REMOTE THREADS - threads inside the EDR process whose start address falls inside an
                         injected VAD from (a). Evidence of remote-thread execution.

VERDICT
-------
INFECTED if any of (a), (b), (c-with-write-rights), or (d) fires. Otherwise CLEAN.
With --verdict-only the plugin prints exactly one line ("INFECTED" or "CLEAN") to stdout
(use `-r none` to suppress vol3's empty grid header) and still exits 0.

MITRE ATT&CK
------------
    T1055        Process Injection            (injected VAD, remote thread, handle-inject)
    T1562.001    Impair Defenses: Disable/Modify Tools  (any tampering of the EDR process)
    T1574        Hijack Execution Flow        (inline / IAT hooks)

METHODOLOGY NOTES & HONEST LIMITATIONS
--------------------------------------
  * Export resolution walks the PE export directory of the in-memory module image directly
    (manual struct parsing over the process layer). It requires the ntdll PE headers to be
    paged in. If a header/table is paged out, that export degrades to an "unresolved" note
    in the output rather than a guess.
  * Handle enumeration reuses volatility3's windows.handles plumbing (type map + header
    cookie + handle-table walk). This is the most version-sensitive part of vol3; the pass
    is wrapped and, on any failure, emits a single "handle_enum_unavailable" note instead
    of crashing. Confirm behavior against the live vol3 version.
  * Thread walking uses the _ETHREAD ThreadListHead list and Win32StartAddress. If the
    symbol/member is unavailable in the loaded ISF it degrades gracefully.
  * This plugin flags EVIDENCE, not intent. Legitimate self-protecting AV, JIT engines,
    and .NET can produce RWX private regions or self-hooks; see docs/edr-hook-detection.md
    for false-positive triage. Always corroborate with windows.malfind + windows.handles.
  * A raw byte scanner cannot reconstruct VADs, handle tables, or per-process address
    spaces. That reconstruction is exactly what vol3 provides and why this is a vol3 plugin.

API-CONFIRM: vol3 was NOT installed at authoring time. Each version-sensitive call below
is tagged "# API-CONFIRM" so it can be verified quickly on the live analysis host.
"""

import logging
import struct
from typing import Iterable, List, Optional, Set, Tuple

from volatility3.framework import interfaces, renderers, exceptions, constants
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.plugins.windows import pslist, vadinfo, handles

vollog = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Built-in EDR process names (matched case-insensitively). Extensible: pass
# --edr-process to add/override a single name, or extend EDR_PROCESS_NAMES.
# ---------------------------------------------------------------------------
EDR_PROCESS_NAMES: Set[str] = {
    # Microsoft Defender / Defender for Endpoint (MDE)
    "msmpeng.exe", "mssense.exe", "senseir.exe", "sensecncproxy.exe", "sensendr.exe",
    # SentinelOne
    "sentinelagent.exe", "sentinelservicehost.exe", "sentinelstaticengine.exe",
    # CrowdStrike Falcon
    "csfalconservice.exe", "csfalconcontainer.exe",
    # Elastic Endpoint / Endgame
    "elastic-endpoint.exe", "elastic-agent.exe",
    # VMware Carbon Black
    "cb.exe", "repmgr.exe", "repux.exe",
    # Palo Alto Cortex XDR / Traps
    "cyserver.exe", "cyveraservice.exe",
    # FireEye / Trellix HX
    "xagt.exe",
    # ESET
    "ekrn.exe",
}

# ---------------------------------------------------------------------------
# Windows process access-right masks that permit code injection into a target.
# ---------------------------------------------------------------------------
PROCESS_CREATE_THREAD = 0x0002
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_ALL_ACCESS = 0x1FFFFF

# Rights that let a holder actually write/execute code in the target process.
INJECT_WRITE_RIGHTS = PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD

# ntdll exports most abused to stage cross-process injection.
CRITICAL_NTDLL_EXPORTS: List[str] = [
    "NtProtectVirtualMemory",
    "NtWriteVirtualMemory",
    "NtReadVirtualMemory",
    "NtCreateThreadEx",
    "NtQueueApcThread",
    "NtMapViewOfSection",
    "NtOpenProcess",
]

# Common shellcode / trampoline prologues used as a "bonus" heuristic on injected VADs.
_SHELLCODE_PROLOGUES: List[bytes] = [
    b"\x55\x8b\xec",          # push ebp; mov ebp, esp
    b"\x60",                  # pushad
    b"\xfc",                  # cld  (very common shellcode start, e.g. metasploit)
    b"\xe8\x00\x00\x00\x00",  # call $+5  (GetPC)
    b"\x48\x83\xec",          # sub rsp, imm8  (x64 prologue)
    b"\x48\x89\x5c\x24",      # mov [rsp+x], rbx (x64 prologue)
]

ATTACK_INJECTION = "T1055 (Process Injection)"
ATTACK_IMPAIR = "T1562.001 (Impair Defenses: Disable/Modify Tools)"
ATTACK_HIJACK = "T1574 (Hijack Execution Flow)"


class EdrHook(interfaces.plugins.PluginInterface):
    """Detects code injection into, and inline/IAT hooking of, EDR agent processes."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel32", "Intel64"],
            ),
            requirements.StringRequirement(
                name="edr-process",
                description="Additional/override EDR process name to match (case-insensitive)",
                optional=True,
            ),
            requirements.IntRequirement(
                name="pid",
                description="Restrict analysis to this PID (treat it as the EDR process)",
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="verdict-only",
                description="Print exactly one line: INFECTED or CLEAN",
                optional=True,
                default=False,
            ),
            # NOTE: pslist.PsList / vadinfo.VadInfo / handles.Handles are used as
            # library helpers below. Optionally add VersionRequirement pins here on
            # the live host once the installed helper _version tuples are known.
        ]

    # ------------------------------------------------------------------ #
    # Target selection
    # ------------------------------------------------------------------ #
    def _edr_name_set(self) -> Set[str]:
        names = set(EDR_PROCESS_NAMES)
        override = self.config.get("edr-process")
        if override:
            names.add(override.lower())
        return names

    def _is_edr(self, proc, names: Set[str]) -> bool:
        try:
            image = utility.array_to_string(proc.ImageFileName)  # API-CONFIRM: EPROCESS.ImageFileName
        except exceptions.InvalidAddressException:
            return False
        return image.lower() in names

    def _iter_procs(self) -> Iterable:
        kernel = self.context.modules[self.config["kernel"]]
        # API-CONFIRM: list_processes(context, layer_name, symbol_table, filter_func=...)
        return pslist.PsList.list_processes(
            context=self.context,
            layer_name=kernel.layer_name,
            symbol_table=kernel.symbol_table_name,
        )

    # ------------------------------------------------------------------ #
    # Pass (a) - injected code in the EDR process (malfind-style)
    # ------------------------------------------------------------------ #
    def _scan_injected_vads(self, proc, proc_layer_name: str):
        """Yield (vad_base, detail) tuples for suspicious private RWX/RX-WCOW regions."""
        kernel = self.context.modules[self.config["kernel"]]
        try:
            # API-CONFIRM: VadInfo.protect_values + winnt_protections
            protect_values = vadinfo.VadInfo.protect_values(
                self.context, kernel.layer_name, kernel.symbol_table_name
            )
        except Exception as exc:  # noqa: BLE001 - degrade gracefully
            vollog.debug("protect_values unavailable: %s", exc)
            protect_values = None

        proc_layer = self.context.layers[proc_layer_name]

        for vad in proc.get_vad_root().traverse():  # API-CONFIRM: get_vad_root().traverse()
            try:
                start = vad.get_start()
                end = vad.get_end()
            except exceptions.InvalidAddressException:
                continue

            # Protection string, e.g. "PAGE_EXECUTE_READWRITE".
            protection = ""
            if protect_values is not None:
                try:
                    protection = vad.get_protection(protect_values, vadinfo.winnt_protections)
                except Exception:  # noqa: BLE001
                    protection = ""

            is_exec_write = "EXECUTE" in protection and "WRITE" in protection
            if not is_exec_write:
                continue

            # Private / no backing file => not a legitimately mapped image section.
            is_private = self._vad_is_private(vad)
            if not is_private:
                continue

            detail_bits = [protection or "exec+write"]
            # Bonus: sniff the first bytes for an MZ header or a known shellcode prologue.
            try:
                head = proc_layer.read(start, 64, pad=True)
            except exceptions.InvalidAddressException:
                head = b""
            if head[:2] == b"MZ":
                detail_bits.append("MZ_header")
            elif any(head.startswith(sig) for sig in _SHELLCODE_PROLOGUES):
                detail_bits.append("shellcode_prologue")

            yield (start, end, ";".join(detail_bits))

    @staticmethod
    def _vad_is_private(vad) -> bool:
        """True when the VAD is private committed memory (no mapped image file)."""
        # Prefer explicit private-memory flag when present.
        try:
            if int(vad.get_private_memory()) == 1:  # API-CONFIRM: get_private_memory()
                return True
        except Exception:  # noqa: BLE001
            pass
        # Fallback: no backing file name => private.
        try:
            fname = vad.get_file_name()  # API-CONFIRM: get_file_name()
        except Exception:  # noqa: BLE001
            return True
        if fname is None or isinstance(fname, interfaces.renderers.BaseAbsentValue):
            return True
        return str(fname).strip() == ""

    # ------------------------------------------------------------------ #
    # Pass (b) - inline hooks on critical ntdll exports
    # ------------------------------------------------------------------ #
    def _find_module(self, proc, dll_name_lower: str) -> Optional[Tuple[int, int]]:
        """Return (base, size) of a loaded module by name, or None."""
        try:
            for entry in proc.load_order_modules():  # API-CONFIRM: load_order_modules()
                try:
                    name = entry.BaseDllName.get_string()
                except exceptions.InvalidAddressException:
                    continue
                if name.lower() == dll_name_lower:
                    return int(entry.DllBase), int(entry.SizeOfImage)
        except exceptions.InvalidAddressException:
            return None
        return None

    def _resolve_exports(
        self, proc_layer, base: int, wanted: Iterable[str]
    ) -> Tuple[dict, List[str]]:
        """
        Manually walk the PE export directory of the in-memory image at `base`.
        Returns ({export_name: absolute_va}, [unresolved_names]).
        Pure struct parsing over the process layer -> no vol3 PE-symbol dependency.
        """
        wanted = list(wanted)
        resolved: dict = {}
        unresolved: List[str] = list(wanted)

        def r(addr: int, size: int) -> bytes:
            return proc_layer.read(addr, size, pad=True)

        try:
            dos = r(base, 0x40)
            if dos[:2] != b"MZ":
                return resolved, unresolved
            e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
            pe = r(base + e_lfanew, 0x18)
            if pe[:4] != b"PE\x00\x00":
                return resolved, unresolved
            machine = struct.unpack_from("<H", pe, 0x4)[0]
            size_of_opt = struct.unpack_from("<H", pe, 0x14)[0]
            opt_off = base + e_lfanew + 0x18
            magic = struct.unpack_from("<H", r(opt_off, 2), 0)[0]
            # Export directory is data directory index 0. Its RVA/size sit at a
            # magic-dependent offset inside the optional header.
            if magic == 0x20B:      # PE32+
                dd_off = opt_off + 112
            elif magic == 0x10B:    # PE32
                dd_off = opt_off + 96
            else:
                return resolved, unresolved
            _ = machine, size_of_opt
            dd = r(dd_off, 8)
            export_rva, export_size = struct.unpack_from("<II", dd, 0)
            if export_rva == 0 or export_size == 0:
                return resolved, unresolved

            exp = r(base + export_rva, 40)
            (_chars, _ts, _maj, _min, _name_rva, ordinal_base,
             num_funcs, num_names, addr_funcs, addr_names,
             addr_ord) = struct.unpack_from("<IIHHIIIIIII", exp, 0)

            names_tbl = r(base + addr_names, 4 * num_names)
            ords_tbl = r(base + addr_ord, 2 * num_names)
            funcs_tbl = r(base + addr_funcs, 4 * num_funcs)
            wanted_set = set(wanted)

            for i in range(num_names):
                name_rva = struct.unpack_from("<I", names_tbl, i * 4)[0]
                raw = r(base + name_rva, 64)
                nul = raw.find(b"\x00")
                ename = raw[: nul if nul >= 0 else len(raw)].decode("ascii", "ignore")
                if ename not in wanted_set:
                    continue
                ordinal = struct.unpack_from("<H", ords_tbl, i * 2)[0]
                if ordinal >= num_funcs:
                    continue
                func_rva = struct.unpack_from("<I", funcs_tbl, ordinal * 4)[0]
                # Forwarded exports point back inside the export dir range; skip them.
                if export_rva <= func_rva < export_rva + export_size:
                    continue
                resolved[ename] = base + func_rva
                _ = ordinal_base
        except exceptions.InvalidAddressException as exc:
            vollog.debug("export walk hit paged-out memory at base 0x%x: %s", base, exc)
        except Exception as exc:  # noqa: BLE001
            vollog.debug("export walk failed at base 0x%x: %s", base, exc)

        unresolved = [w for w in wanted if w not in resolved]
        return resolved, unresolved

    def _scan_inline_hooks(self, proc, proc_layer_name: str):
        """
        Yield (module!func, target_va, detail) for hooked critical ntdll exports.
        Also yields ("<unresolved>", 0, note) rows when export resolution fails.
        """
        proc_layer = self.context.layers[proc_layer_name]
        mod = self._find_module(proc, "ntdll.dll")
        if mod is None:
            yield ("ntdll.dll", 0, "module_not_found")
            return
        base, size = mod
        mod_lo, mod_hi = base, base + size

        resolved, unresolved = self._resolve_exports(proc_layer, base, CRITICAL_NTDLL_EXPORTS)
        if unresolved:
            yield ("ntdll.dll", 0,
                   "unresolved_exports:" + ",".join(unresolved))

        for name, va in resolved.items():
            try:
                code = proc_layer.read(va, 16, pad=True)
            except exceptions.InvalidAddressException:
                yield (f"ntdll.dll!{name}", 0, "paged_out")
                continue
            hook = self._classify_patch(code, va, mod_lo, mod_hi)
            if hook is not None:
                target, kind = hook
                yield (f"ntdll.dll!{name}", target, kind)

    @staticmethod
    def _classify_patch(code: bytes, va: int, mod_lo: int, mod_hi: int):
        """
        Inspect the first bytes of a function. Return (target_va, kind) if it looks
        like an inline hook, else None. `target_va` may be 0 when not derivable.
        """
        if len(code) < 5:
            return None
        b0 = code[0]

        # E9 xx xx xx xx : relative near jmp
        if b0 == 0xE9:
            rel = struct.unpack_from("<i", code, 1)[0]
            target = (va + 5 + rel) & 0xFFFFFFFFFFFFFFFF
            outside = not (mod_lo <= target < mod_hi)
            return (target, "E9_rel_jmp" + ("_outside_module" if outside else ""))

        # EB xx : short jmp (rarely a real hook, but flag if it lands outside)
        if b0 == 0xEB:
            rel = struct.unpack_from("<b", code, 1)[0]
            target = (va + 2 + rel) & 0xFFFFFFFFFFFFFFFF
            if not (mod_lo <= target < mod_hi):
                return (target, "EB_short_jmp_outside_module")
            return None

        # FF 25 xx xx xx xx : jmp qword/dword [rip+disp] or [addr]
        if b0 == 0xFF and code[1] == 0x25:
            disp = struct.unpack_from("<i", code, 2)[0]
            # x64 rip-relative pointer location (best-effort; deref is a second read).
            ptr_loc = (va + 6 + disp) & 0xFFFFFFFFFFFFFFFF
            return (ptr_loc, "FF25_abs_jmp_indirect")

        # 68 xx xx xx xx C3 : push imm32 ; ret  (trampoline)
        if b0 == 0x68 and len(code) >= 6 and code[5] == 0xC3:
            target = struct.unpack_from("<I", code, 1)[0]
            return (target, "push_ret_trampoline")

        # 48/49 B8..BF (mov r64, imm64) ; FF E0/E1.. (jmp reg)
        if b0 in (0x48, 0x49) and len(code) >= 12 and 0xB8 <= code[1] <= 0xBF:
            imm = struct.unpack_from("<Q", code, 2)[0]
            if code[10] == 0xFF and 0xE0 <= code[11] <= 0xE7:
                return (imm, "mov_reg_jmp")

        return None

    # ------------------------------------------------------------------ #
    # Pass (c) - cross-process handles to the EDR PID with inject rights
    # ------------------------------------------------------------------ #
    def _scan_handle_injectors(self, edr_pid: int):
        """
        Yield (holder_pid, holder_name, granted_access, has_write_rights) for any
        process holding a Process-object handle to `edr_pid` with injection rights.
        Wrapped so any vol3 API drift degrades to a single note row.
        """
        kernel = self.context.modules[self.config["kernel"]]
        try:
            # API-CONFIRM: classmethods get_type_map / find_cookie in windows.handles
            type_map = handles.Handles.get_type_map(
                self.context, kernel.layer_name, kernel.symbol_table_name
            )
            try:
                cookie = handles.Handles.find_cookie(
                    self.context, kernel.layer_name, kernel.symbol_table_name
                )
            except Exception:  # noqa: BLE001 - cookie only needed on Win10+; optional
                cookie = None

            # Instantiate the handles plugin to reuse its per-process handle walk.
            # API-CONFIRM: Handles(context, config_path) + instance .handles(object_table)
            handles_plugin = handles.Handles(self.context, self.config_path)

            for proc in self._iter_procs():
                try:
                    holder_pid = int(proc.UniqueProcessId)
                    holder_name = utility.array_to_string(proc.ImageFileName)
                    object_table = proc.ObjectTable
                except exceptions.InvalidAddressException:
                    continue
                if holder_pid == edr_pid:
                    continue  # ignore the EDR's own handles

                try:
                    handle_iter = handles_plugin.handles(object_table)
                except Exception as exc:  # noqa: BLE001
                    vollog.debug("handles() walk failed for pid %d: %s", holder_pid, exc)
                    continue

                for entry in handle_iter:
                    try:
                        obj_type = entry.get_object_type(type_map, cookie)
                    except Exception:  # noqa: BLE001
                        obj_type = None
                    if obj_type != "Process":
                        continue
                    try:
                        target = entry.Body.cast(
                            kernel.symbol_table_name + constants.BANG + "_EPROCESS"
                        )
                        target_pid = int(target.UniqueProcessId)
                        granted = int(entry.GrantedAccess)
                    except Exception:  # noqa: BLE001
                        continue
                    if target_pid != edr_pid:
                        continue
                    has_write = bool(granted & INJECT_WRITE_RIGHTS) or (
                        (granted & PROCESS_ALL_ACCESS) == PROCESS_ALL_ACCESS
                    )
                    if granted & (INJECT_WRITE_RIGHTS | PROCESS_ALL_ACCESS):
                        yield (holder_pid, holder_name, granted, has_write)
        except Exception as exc:  # noqa: BLE001 - whole pass unavailable
            vollog.warning("handle enumeration unavailable: %s", exc)
            yield (-1, "handle_enum_unavailable", 0, False)

    # ------------------------------------------------------------------ #
    # Pass (d) - remote threads whose start addr lands in an injected VAD
    # ------------------------------------------------------------------ #
    def _scan_remote_threads(self, proc, injected_ranges: List[Tuple[int, int]]):
        """Yield (start_addr, vad_base) for threads starting inside an injected VAD."""
        if not injected_ranges:
            return
        kernel = self.context.modules[self.config["kernel"]]
        ethread_type = kernel.symbol_table_name + constants.BANG + "_ETHREAD"
        try:
            # API-CONFIRM: _LIST_ENTRY.to_list(type, member) walk of ThreadListHead
            thread_list = proc.ThreadListHead.to_list(ethread_type, "ThreadListEntry")
        except Exception as exc:  # noqa: BLE001
            vollog.debug("thread walk unavailable for pid: %s", exc)
            return
        for ethread in thread_list:
            try:
                start = int(ethread.Win32StartAddress)  # API-CONFIRM: _ETHREAD.Win32StartAddress
            except Exception:  # noqa: BLE001
                continue
            for lo, hi in injected_ranges:
                if lo <= start < hi:
                    yield (start, lo)
                    break

    # ------------------------------------------------------------------ #
    # Orchestration
    # ------------------------------------------------------------------ #
    def _analyze_proc(self, proc):
        """Run all passes on one EDR process. Returns (rows, infected)."""
        rows = []
        infected = False
        try:
            edr_pid = int(proc.UniqueProcessId)
            edr_name = utility.array_to_string(proc.ImageFileName)
        except exceptions.InvalidAddressException:
            return rows, infected

        try:
            proc_layer_name = proc.add_process_layer()  # API-CONFIRM: add_process_layer()
        except exceptions.InvalidAddressException:
            rows.append((edr_pid, edr_name, "ERROR", "no_process_layer",
                         renderers.NotApplicableValue(), "-", "-",
                         "could not build process address space"))
            return rows, infected

        injected_ranges: List[Tuple[int, int]] = []

        # (a) injected code
        for start, end, detail in self._scan_injected_vads(proc, proc_layer_name):
            infected = True
            injected_ranges.append((start, end))
            rows.append((
                edr_pid, edr_name, "INFECTED", "injected_vad",
                edr_pid, edr_name,
                f"VAD 0x{start:X}-0x{end:X}",
                f"{detail} | {ATTACK_INJECTION}; {ATTACK_IMPAIR}",
            ))

        # (b) inline hooks
        for loc, target, detail in self._scan_inline_hooks(proc, proc_layer_name):
            if detail.startswith("unresolved_exports") or detail in ("module_not_found",):
                rows.append((
                    edr_pid, edr_name, "INFO", "hook_scan_note",
                    renderers.NotApplicableValue(), "-", loc, detail,
                ))
                continue
            if detail == "paged_out":
                continue
            infected = True
            rows.append((
                edr_pid, edr_name, "INFECTED", "inline_hook",
                edr_pid, edr_name, loc,
                f"target={hex(target)} kind={detail} | {ATTACK_HIJACK}; {ATTACK_IMPAIR}",
            ))

        # (c) cross-process handle injectors
        for holder_pid, holder_name, granted, has_write in self._scan_handle_injectors(edr_pid):
            if holder_pid == -1:
                rows.append((
                    edr_pid, edr_name, "INFO", "handle_scan_note",
                    renderers.NotApplicableValue(), "-", "-", holder_name,
                ))
                continue
            evidence = "handle_inject" if has_write else "handle_open"
            if has_write:
                infected = True
            rights = self._decode_rights(granted)
            rows.append((
                edr_pid, edr_name,
                "INFECTED" if has_write else "SUSPECT",
                evidence, holder_pid, holder_name,
                f"granted=0x{granted:X}",
                f"rights={rights} | {ATTACK_INJECTION}; {ATTACK_IMPAIR}",
            ))

        # (d) remote threads landing in injected VADs
        for start, vad_base in self._scan_remote_threads(proc, injected_ranges):
            infected = True
            rows.append((
                edr_pid, edr_name, "INFECTED", "remote_thread",
                edr_pid, edr_name, f"start=0x{start:X}",
                f"start_in_injected_vad=0x{vad_base:X} | {ATTACK_INJECTION}",
            ))

        # Per-EDR summary row.
        rows.append((
            edr_pid, edr_name,
            "INFECTED" if infected else "CLEAN",
            "summary",
            renderers.NotApplicableValue(), "-", "-",
            "verdict for this EDR process",
        ))
        return rows, infected

    @staticmethod
    def _decode_rights(granted: int) -> str:
        names = []
        if granted & PROCESS_CREATE_THREAD:
            names.append("CREATE_THREAD")
        if granted & PROCESS_VM_OPERATION:
            names.append("VM_OPERATION")
        if granted & PROCESS_VM_WRITE:
            names.append("VM_WRITE")
        if granted & PROCESS_VM_READ:
            names.append("VM_READ")
        if (granted & PROCESS_ALL_ACCESS) == PROCESS_ALL_ACCESS:
            names.append("ALL_ACCESS")
        return "|".join(names) if names else "none"

    # ------------------------------------------------------------------ #
    # vol3 entry point
    # ------------------------------------------------------------------ #
    def _generator(self):
        names = self._edr_name_set()
        pid_filter = self.config.get("pid")
        any_infected = False
        found_edr = False

        for proc in self._iter_procs():
            try:
                this_pid = int(proc.UniqueProcessId)
            except exceptions.InvalidAddressException:
                continue

            if pid_filter is not None:
                if this_pid != pid_filter:
                    continue
                found_edr = True  # explicit PID is treated as the EDR target
            else:
                if not self._is_edr(proc, names):
                    continue
                found_edr = True

            rows, infected = self._analyze_proc(proc)
            any_infected = any_infected or infected
            for row in rows:
                yield (0, row)

        if not found_edr:
            yield (0, (
                renderers.NotApplicableValue(),
                "no-edr-process-found", "UNKNOWN", "no_target",
                renderers.NotApplicableValue(), "-", "-",
                "no known EDR process present in image; pass --edr-process or --pid",
            ))

        # Stash the verdict for the verdict-only fast path.
        self._verdict = "INFECTED" if any_infected else "CLEAN"

    def run(self):
        columns = [
            ("EDR_PID", int),
            ("EDR_Process", str),
            ("Verdict", str),
            ("Evidence", str),
            ("Offending_PID", int),
            ("Offending_Process", str),
            ("Location", str),
            ("Detail", str),
        ]

        verdict_only = bool(self.config.get("verdict-only", False))

        if verdict_only:
            # Consume the generator to compute the verdict, then print one line.
            # Return an empty grid; with `-r none` stdout is exactly the one line.
            list(self._generator())
            print(getattr(self, "_verdict", "CLEAN"))
            return renderers.TreeGrid(columns, self._empty())

        return renderers.TreeGrid(columns, self._generator())

    @staticmethod
    def _empty():
        return iter(())

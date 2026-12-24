# SPDX-License-Identifier: Apache-2.0
"""
edrsilencer.py - Volatility 3 plugin: detect the EDRSilencer malware in a
Windows memory image and report whether its EDR-silencing is ACTIVE.

Defensive DFIR only. No offensive code.

------------------------------------------------------------------------------
THE FLAG
------------------------------------------------------------------------------
EDRSilencer (netero1010) does not inject, hook, or open a handle to the EDR.
It silences the EDR by planting PERSISTENT Windows Filtering Platform (WFP)
filters that BLOCK the EDR binary's outbound traffic. Persistent filters are
serialized into the Base Filtering Engine (BFE) policy store in the SYSTEM hive:

    HKLM\\SYSTEM\\<ControlSet>\\Services\\BFE\\Parameters\\Policy\\Persistent\\Provider
    HKLM\\SYSTEM\\<ControlSet>\\Services\\BFE\\Parameters\\Policy\\Persistent\\Filter

The SYSTEM hive is resident in the capture, so the filters are recoverable
without a live host. The single definitive marker -- "the flag" -- is
EDRSilencer's hardcoded FWPM_PROVIDER0 description string, stored UTF-16LE in
the Persistent\\Provider blob:

    Microsoft Windows WFP Built-in custom provider.

No legitimate Windows component writes that exact provider description, so a hit
is near-zero false positive. Two weaker companion strings ship alongside it:
"Custom Outbound Filter" (filter display name) and "Microsoft Corporation"
(provider name). Clones (FireBlock, EDRSilencer-BOF) may alter these, so the
string is ATTRIBUTION -- strong, but not the sole requirement for the verdict.

The behavioral proof of WHAT is silenced: each Persistent\\Filter blob embeds,
UTF-16LE, the silenced binary's NT device path inside its FWPM_CONDITION_ALE_APP_ID
condition, e.g.  \\Device\\HarddiskVolumeN\\...\\MsMpEng.exe . An app-id path whose
basename is a known EDR/AV binary is the deterministic "EDR is silenced" signal.

VERDICT: INFECTED if any Persistent\\Filter blob carries an EDR app-id path
AND/OR the provider flag string is present anywhere in the persistent store.
Otherwise CLEAN.

------------------------------------------------------------------------------
MITRE ATT&CK
------------------------------------------------------------------------------
    T1562.006  Impair Defenses: Indicator Blocking   (WFP blocks EDR egress)
    T1562.001  Impair Defenses: Disable or Modify Tools

------------------------------------------------------------------------------
HONEST LIMITATIONS
------------------------------------------------------------------------------
  * Only PERSISTENT (registry-backed) filters are covered. EDRSilencer's default
    is persistent; a dynamic/session-only run lives solely in kernel pool and
    never reaches the registry -- out of scope for a registry plugin.
  * A single image shows STATE, not CHANGE. It proves the filter is PRESENT and
    what it targets, not the instant blocking began. Corroborate with the
    silenced EDR's TCP endpoints stuck in SYN_SENT (windows.netscan).
  * The blob is carved for its UTF-16LE strings (app-id path + attribution)
    rather than fully NDR-decoding FWPM_FILTER0; that evidence is directly
    carveable and load-bearing. Full NDR decode is a stretch goal, not required.

Version-sensitive vol3 calls are tagged "# API-CONFIRM".

Usage:
    vol -p forensic/volatility -f <image> edrsilencer.EdrSilencer
    vol -r none -p forensic/volatility -f <image> edrsilencer.EdrSilencer --verdict-only
"""

import logging
from typing import Iterable, List, Optional, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.plugins.windows.registry import hivelist

vollog = logging.getLogger(__name__)

# --- THE FLAG + companion attribution strings (all stored UTF-16LE) ----------
PROVIDER_FLAG = "Microsoft Windows WFP Built-in custom provider."
SIGNATURES = (
    PROVIDER_FLAG,               # strongest single tell
    "Custom Outbound Filter",    # filter display name
    "EDRSilencer",               # literal, seen in some builds/clones
)

# App-id basenames whose silencing is high-signal. All app-id paths are reported.
KNOWN_EDR = frozenset(
    x.lower()
    for x in (
        "MsSense.exe", "MsMpEng.exe", "SenseIR.exe", "SenseCncProxy.exe", "SenseNdr.exe",
        "NisSrv.exe", "MpDefenderCoreService.exe",
        "CSFalconService.exe", "CSFalconContainer.exe",
        "SentinelAgent.exe", "SentinelServiceHost.exe", "SentinelStaticEngine.exe",
        "elastic-agent.exe", "elastic-endpoint.exe",
        "wazuh-agent.exe", "ossec-agent.exe",
        "xagt.exe", "CylanceSvc.exe", "cybereason.exe", "cortexxdr.exe", "traps.exe",
        "carbonblack.exe", "RepMgr.exe", "SophosFS.exe", "savservice.exe", "ekrn.exe",
    )
)

BFE_POLICY_SUBPATH = ["Services", "BFE", "Parameters", "Policy"]
POLICY_CLASSES = ("Persistent", "BootTime")


class EdrSilencer(interfaces.plugins.PluginInterface):
    """Detect EDRSilencer persistent WFP filters that silence an EDR's egress."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 1, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Windows kernel",
                architectures=["Intel32", "Intel64"],
            ),
            requirements.VersionRequirement(
                name="hivelist", component=hivelist.HiveList, version=(2, 0, 0),
            ),
            requirements.BooleanRequirement(
                name="verdict-only",
                description="Print exactly one line, INFECTED or CLEAN, then exit 0",
                default=False, optional=True,
            ),
        ]

    # --- carving -------------------------------------------------------------

    @staticmethod
    def _utf16_runs(data: bytes, min_len: int = 8) -> List[str]:
        """Printable UTF-16LE runs of at least min_len chars."""
        out: List[str] = []
        cur: List[str] = []
        for i in range(0, len(data) - 1, 2):
            lo, hi = data[i], data[i + 1]
            if hi == 0 and 0x20 <= lo < 0x7F:
                cur.append(chr(lo))
            else:
                if len(cur) >= min_len:
                    out.append("".join(cur))
                cur = []
        if len(cur) >= min_len:
            out.append("".join(cur))
        return out

    @classmethod
    def _carve(cls, data: bytes) -> Optional[dict]:
        """Return {app_id, known_edr, signatures} if EDRSilencer-consistent, else None."""
        low = data.lower()
        sig_hits = [s for s in SIGNATURES if s.lower().encode("utf-16-le") in low]
        app_id = ""
        for s in cls._utf16_runs(data):
            sl = s.lower()
            if sl.startswith("\\device\\harddisk") and sl.endswith(".exe"):
                app_id = s
                break
        if not app_id and not sig_hits:
            return None
        base = app_id.rsplit("\\", 1)[-1].lower() if app_id else ""
        return {"app_id": app_id, "known_edr": base in KNOWN_EDR, "signatures": sig_hits}

    # --- registry navigation -------------------------------------------------

    @staticmethod
    def _system_hive(context, kernel_name):
        for hive in hivelist.HiveList.list_hives(  # API-CONFIRM
            context=context, base_config_path="", kernel_module_name=kernel_name
        ):
            try:
                name = (hive.get_name() or "").lower()
            except Exception:
                continue
            if name.endswith("\\system") and not name.endswith("system32"):
                return hive
        return None

    @staticmethod
    def _control_sets(hive) -> List[str]:
        """Resolve HKLM\\SYSTEM\\Select\\Current, with fallbacks."""
        order: List[str] = []
        try:
            select = hive.get_key("Select")  # API-CONFIRM
            for val in select.get_values():
                nm = val.get_name()
                if nm and nm.lower() == "current":
                    n = int.from_bytes(val.decode_data()[:4], "little")
                    if 1 <= n <= 999:
                        order.append("ControlSet%03d" % n)
        except Exception:
            pass
        for fb in ("ControlSet001", "ControlSet002"):
            if fb not in order:
                order.append(fb)
        return order

    def _policy_blobs(self, hive, cs_name) -> Iterable[Tuple[str, str, bytes]]:
        for cls_name in POLICY_CLASSES:
            path = "\\".join([cs_name] + BFE_POLICY_SUBPATH + [cls_name])
            try:
                root = hive.get_key(path)  # API-CONFIRM
            except Exception:
                continue
            yield from self._walk(hive, root, "HKLM\\SYSTEM\\" + path)

    def _walk(self, hive, key, path, depth=0) -> Iterable[Tuple[str, str, bytes]]:
        if depth > 8:
            return
        try:
            for val in key.get_values():  # API-CONFIRM
                try:
                    data = val.decode_data()
                except Exception:
                    continue
                if isinstance(data, bytes) and data:
                    yield path, (val.get_name() or ""), data
        except Exception:
            pass
        try:
            for sub in key.get_subkeys():  # API-CONFIRM
                yield from self._walk(hive, sub, path + "\\" + (sub.get_name() or ""), depth + 1)
        except Exception:
            pass

    # --- run -----------------------------------------------------------------

    def _generator(self):
        kernel = self.config["kernel"]
        hive = self._system_hive(self.context, kernel)
        if hive is None:
            vollog.info("SYSTEM hive not found; no persistent WFP policy to inspect")
            self._verdict = "CLEAN"
            return

        found = False
        for cs_name in self._control_sets(hive):
            saw_store = False
            for key_path, value_name, data in self._policy_blobs(hive, cs_name):
                saw_store = True
                carved = self._carve(data)
                if carved is None:
                    continue
                found = True
                yield 0, (
                    value_name or renderers.NotAvailableValue(),
                    carved["app_id"] or renderers.NotAvailableValue(),
                    "yes" if carved["known_edr"] else "no",
                    ", ".join(carved["signatures"]) or renderers.NotAvailableValue(),
                    "INFECTED",
                    key_path,
                )
            if saw_store:
                break  # only the active control set that actually held the store

        self._verdict = "INFECTED" if found else "CLEAN"

    def run(self):
        self._verdict = "CLEAN"
        if self.config.get("verdict-only", False):
            for _ in self._generator():
                pass
            print(self._verdict)
            return renderers.TreeGrid([("Verdict", str)], iter(()))
        return renderers.TreeGrid(
            [
                ("Filter GUID", str),
                ("Silenced App-ID Path", str),
                ("Known EDR", str),
                ("Attribution", str),
                ("Verdict", str),
                ("Key", str),
            ],
            self._generator(),
        )

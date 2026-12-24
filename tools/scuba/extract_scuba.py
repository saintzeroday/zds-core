#!/usr/bin/env python3
"""Extract SCuBA policy ID + title pairs from CISA baselines into JSON."""
import json
import re
import sys
from pathlib import Path

HEAD_RE = re.compile(r'^#+\s+((?:MS|GWS)\.[A-Z]+\.\d+\.\d+v\d+)\s*(?:Instructions)?\s*$')
INSTRUCTIONS_SUFFIX = re.compile(r'\s*Instructions\s*$', re.I)
CRITICALITY_RE = re.compile(r'Criticality:\s*([A-Z][A-Z/ ]+?)\s*-->')


def parse_file(path: Path, product: str, suite: str) -> list[dict]:
    out: list[dict] = []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].rstrip()
        m = HEAD_RE.match(line)
        if not m:
            i += 1
            continue
        # Skip Instructions sections — we want the policy section, not the howto
        if INSTRUCTIONS_SUFFIX.search(line):
            i += 1
            continue
        pid = m.group(1)
        # Find title: next non-blank line that isn't a badge / link / html comment
        title = ""
        criticality = ""
        j = i + 1
        while j < len(lines):
            cand = lines[j].strip()
            j += 1
            if not cand:
                continue
            if cand.startswith("[!"):  # badge image
                continue
            if cand.startswith("<!--"):
                cm = CRITICALITY_RE.search(cand)
                if cm:
                    criticality = cm.group(1).strip()
                continue
            if cand.startswith("- _"):  # metadata line
                continue
            title = cand
            break
        # Scan a few more lines for criticality if not yet found
        k = j
        while k < len(lines) and k < j + 8:
            cm = CRITICALITY_RE.search(lines[k])
            if cm:
                criticality = cm.group(1).strip()
                break
            k += 1
        if not criticality:
            t_upper = title.upper()
            if "SHALL NOT" in t_upper or "SHALL" in t_upper:
                criticality = "SHALL"
            elif "SHOULD NOT" in t_upper or "SHOULD" in t_upper:
                criticality = "SHOULD"
            elif "MAY" in t_upper:
                criticality = "MAY"
        out.append({
            "id": pid,
            "title": title.strip().rstrip("."),
            "criticality": criticality,
            "product": product,
            "suite": suite,
        })
        i = j
    return out


def product_from_id(pid: str) -> str:
    parts = pid.split(".")
    return parts[1] if len(parts) >= 2 else ""


def main() -> int:
    root_m365 = Path("/tmp/ScubaGear/PowerShell/ScubaGear/baselines")
    root_gws = Path("/tmp/ScubaGoggles/scubagoggles/baselines")
    all_policies: list[dict] = []
    # M365
    product_map_m365 = {
        "aad.md": "Entra ID",
        "defender.md": "Defender",
        "exo.md": "Exchange Online",
        "powerbi.md": "Power BI",
        "powerplatform.md": "Power Platform",
        "sharepoint.md": "SharePoint",
        "teams.md": "Teams",
        "securitysuite.md": "Security Suite",
    }
    for fname, product in product_map_m365.items():
        p = root_m365 / fname
        if not p.exists():
            continue
        all_policies.extend(parse_file(p, product, "M365"))
    # GWS
    product_map_gws = {
        "gmail.md": "Gmail",
        "drive.md": "Drive and Docs",
        "calendar.md": "Calendar",
        "chat.md": "Chat",
        "classroom.md": "Classroom",
        "commoncontrols.md": "Common Controls",
        "gemini.md": "Gemini",
        "groups.md": "Groups for Business",
        "meet.md": "Meet",
        "sites.md": "Sites",
        "assuredcontrols.md": "Assured Controls",
    }
    for fname, product in product_map_gws.items():
        p = root_gws / fname
        if not p.exists():
            continue
        all_policies.extend(parse_file(p, product, "GWS"))
    # De-dupe by ID, keep the first with a non-empty title
    seen: dict[str, dict] = {}
    for pol in all_policies:
        if pol["id"] not in seen or (not seen[pol["id"]]["title"] and pol["title"]):
            seen[pol["id"]] = pol
    out = sorted(seen.values(), key=lambda p: p["id"])
    json.dump(out, sys.stdout, indent=2)
    print(file=sys.stderr)
    print(f"Total: {len(out)} policies "
          f"(M365={sum(1 for p in out if p['suite']=='M365')}, "
          f"GWS={sum(1 for p in out if p['suite']=='GWS')})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Generate Go literal slices of BaselineControl entries from scuba_policies.json."""
import json
import sys


def go_str(s: str) -> str:
    # Use Go raw string when possible (no backticks in source), else escape.
    if "`" not in s:
        return "`" + s + "`"
    s = s.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + s + '"'


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: gen_scuba_go.py <json> <suite M365|GWS> <out.go>", file=sys.stderr)
        return 2
    data = json.load(open(sys.argv[1]))
    suite = sys.argv[2]
    out = sys.argv[3]
    rows = [p for p in data if p["suite"] == suite]
    var = "baselineM365" if suite == "M365" else "baselineGWS"
    fn = "M365Baseline" if suite == "M365" else "GWSBaseline"
    with open(out, "w") as f:
        f.write("// Code generated from CISA SCuBA baselines. DO NOT EDIT BY HAND.\n")
        f.write("// Source: cisagov/ScubaGear and cisagov/ScubaGoggles (CC0-1.0).\n")
        f.write("// Regenerate via tools/extract_scuba.py + tools/gen_scuba_go.py.\n\n")
        f.write("package scuba\n\n")
        f.write(f"// {fn} returns the bundled CISA SCuBA {suite} baseline policies.\n")
        f.write(f"func {fn}() []BaselineControl {{\n")
        f.write(f"\treturn {var}\n")
        f.write("}\n\n")
        f.write(f"var {var} = []BaselineControl{{\n")
        for p in rows:
            id_ = p["id"]
            product = p["product"]
            title = (p["title"] or "").strip()
            criticality = p["criticality"] or ""
            f.write(
                "\t{ID: " + go_str(id_) +
                ", Product: " + go_str(product) +
                ", Suite: " + go_str(suite) +
                ", Criticality: " + go_str(criticality) +
                ", Title: " + go_str(title) +
                "},\n"
            )
        f.write("}\n")
    print(f"Wrote {len(rows)} {suite} policies to {out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

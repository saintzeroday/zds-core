#!/usr/bin/env python3
"""Run the compiled disposable scenario only after the existing Graph admits it.

Graph code/catalog/state and owner identity are trusted parent configuration,
never model, fixture or receipt input. This invokes the existing admission code;
it does not introduce a second graph or scheduler.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone

sys.dont_write_bytecode = True


def main():
    parser = argparse.ArgumentParser()
    for name in ("binary", "workspace", "graph", "catalog", "tasks", "locks", "evidence"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--owner-task", required=True)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("zds_existing_graph", args.graph)
    graph = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(graph)
    catalog = json.loads(args.catalog.read_text())
    decision = graph.admission(catalog, "ZDS Core", "INTEGRATE_EXISTING")
    owners, provenance = graph.admission_ownership(decision, args.tasks, args.locks)
    other_owners = [o for o in owners if o["task"] != args.owner_task]
    allowed = decision["disposition"] == "ALLOW" and not other_owners
    record = {
        "disposition": "ALLOW" if allowed else "DENY",
        "capability": "ZDS Core",
        "decision": decision,
        "owners": other_owners,
        "owner_claim": {"task": args.owner_task, "matching_records": [o for o in owners if o["task"] == args.owner_task]},
        "state_provenance": provenance,
        "graph_sha256": hashlib.sha256(args.graph.read_bytes()).hexdigest(),
        "catalog_sha256": hashlib.sha256(args.catalog.read_bytes()).hexdigest(),
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }
    raw = (json.dumps(record, indent=2) + "\n").encode()
    with args.evidence.open("xb") as handle:
        handle.write(raw)
    if not allowed:
        print("existing Graph denied scenario dispatch", file=sys.stderr)
        return 2
    return subprocess.run([
        str(args.binary.resolve()), "local-runtime", "--workspace", str(args.workspace.resolve()),
        "--graph-admission", str(args.evidence.resolve()),
        "--graph-sha256", hashlib.sha256(raw).hexdigest(),
    ], check=False, timeout=45).returncode


if __name__ == "__main__":
    raise SystemExit(main())

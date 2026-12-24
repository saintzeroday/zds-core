#!/usr/bin/env python3
"""Finite CLI integration check with synthetic source and real offline compute.

Requires an already built Core binary and provisioned private test runtime/image.
No model calls, image downloads, host-source edits or persistent services.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "runtime", "image", "out"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    checks = []
    with tempfile.TemporaryDirectory(prefix="zds-repair-cli-") as temp:
        root = Path(temp)
        database = root / "core.db"
        spec = {
            "version": 1, "id": "cli-smoke", "tenant_id": 1,
            "objective": "Return JSON value equal to twice the input value.",
            "classification": "PUBLIC",
            "base_files": {"main.py": 'print(\'{"value":0}\')\n'},
            "allowed_paths": ["main.py"],
            "command": ["/usr/local/bin/python3", "-I", "-B", "main.py"],
            "cases": [
                {"name": "two", "input": {"value": 2}, "expected": {"value": 4}},
                {"name": "three", "input": {"value": 3}, "expected": {"value": 6}},
            ],
            "max_attempts": 2,
            "deadline": (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat(),
            "image": args.image,
        }
        spec_path = root / "contract.json"
        spec_path.write_text(json.dumps(spec))
        original_hash = hashlib.sha256(spec_path.read_bytes()).hexdigest()

        def run(action, *extra, fail=False):
            command = [args.binary, "repair", action, "--state-db", str(database),
                       "--run-id", spec["id"], *extra]
            result = subprocess.run(command, capture_output=True, text=True, timeout=180)
            if fail:
                assert result.returncode != 0, action + " unexpectedly passed"
                checks.append({"action": action, "expected_rejection": True})
                return None
            if result.returncode:
                raise RuntimeError(action + " failed: " + result.stderr[-2000:])
            data = json.loads(result.stdout)
            checks.append({"action": action, "status": data["status"],
                           "attempts": data["attempts"]})
            return data

        assert run("init", "--spec", str(spec_path))["status"] == "baseline_pending"
        run("init", "--spec", str(spec_path), fail=True)
        assert run("verify", "--runtime-dir", args.runtime)["status"] == "ready"
        request = run("next")["request"]
        assert len(request["feedback"]) == 2 and not any(c["passed"] for c in request["feedback"])
        run("pause")
        assert run("next")["status"] == "paused"
        run("resume")
        assert run("next")["request"] == request
        proposal = {
            "base_sha256": request["base_sha256"],
            "hypothesis": "The constant output must use the parsed input.",
            "changes": [{"path": "main.py", "content":
                         'import json,sys\nx=json.load(sys.stdin)\nprint(json.dumps({"value":x["value"]*2}))\n',
                         "delete": False}],
            "lesson": "Synthetic fixture proposal; not a live model response.",
        }
        proposal_path = root / "proposal.json"
        proposal_path.write_text(json.dumps(proposal))
        assert run("submit", "--proposal", str(proposal_path))["status"] == "verification_pending"
        result = run("verify", "--runtime-dir", args.runtime)
        assert result["status"] == "awaiting_review" and result["attempts"] == 1
        export_path = root / "candidate.json"
        run("export", "--out", str(export_path))
        exported = json.loads(export_path.read_text())
        assert exported["approval"] == "pending" and len(exported["changes"]) == 1
        assert exported["changes"][0]["before"] == spec["base_files"]["main.py"]
        export_hash = hashlib.sha256(export_path.read_bytes()).hexdigest()
        run("export", "--out", str(export_path), fail=True)
        assert hashlib.sha256(export_path.read_bytes()).hexdigest() == export_hash
        assert hashlib.sha256(spec_path.read_bytes()).hexdigest() == original_hash
        final = {
            "kind": "real CLI and offline containers, synthetic source/proposal",
            "model_calls": 0, "baseline_passed": 0, "candidate_passed": 2,
            "total_cases": 2, "original_unchanged": True,
            "same_attempt_after_pause": True, "export_overwrite_rejected": True,
            "final_status": result["status"], "checks": checks,
        }
        with Path(args.out).open("x") as out:
            json.dump(final, out, indent=2)
            out.write("\n")
        print(json.dumps({"status": "passed", "checks": len(checks), "model_calls": 0}))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Offline validation: separate trusted pins plus concrete expected scenario output."""
import argparse
import base64
import json
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser()
    for name in ("binary", "scenario", "pins", "expected"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    subprocess.run([str(args.binary.resolve()), "local-runtime-verify", "--scenario", str(args.scenario.resolve()), "--pins", str(args.pins.resolve())], check=True, timeout=15)
    observed = json.loads(args.scenario.read_text())
    expected = json.loads(args.expected.read_text())
    for name in ("version", "final_finding_state", "writes", "replay_denied"):
        if observed[name] != expected[name]:
            raise SystemExit("scenario summary mismatch: " + name)
    for name in ("baseline", "changed", "final"):
        observation = observed[name.title()]
        if len(observation["snapshot"]["findings"]) != expected[name + "_findings"]:
            raise SystemExit("finding count mismatch: " + name)
        config = json.loads(base64.b64decode(observation["data"], validate=True))
        if config["secure"] != expected[name + "_secure"]:
            raise SystemExit("configuration mismatch: " + name)
    print("all expected local scenario outputs verified")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Synthetic subprocess contracts; no Core binary, VM, network, or database is used."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name("run-local-vm-validation.sh")


class LabScriptContracts(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.output = self.root / "results"
        self.calls = self.root / "calls.jsonl"
        self.env = {"PATH": str(self.bin) + os.pathsep + os.defpath,
                    "HOME": str(self.root), "FIXTURE_CALLS": str(self.calls)}
        self.write_executable("nmap", '#!/bin/sh\nprintf "synthetic nmap\\n"\n')
        self.write_executable("go", '#!/bin/sh\necho "unexpected build" >&2\nexit 99\n')
        self.write_executable("sqlite3", '''#!/usr/bin/env python3
import os,sys
query=sys.argv[-1]
if os.environ.get("FIXTURE_DB_FAIL"): sys.exit(2)
if "COUNT(*)" in query:
 print("0" if "cve_id" in query else "1")
elif "SELECT ip_address, hostname FROM" in query: print("192.0.2.20|synthetic")
else: print("synthetic evidence row")
''')
        self.core = self.write_executable("reviewed-core", '''#!/usr/bin/env python3
import json,os,pathlib,sys
args=sys.argv[1:]
with open(os.environ["FIXTURE_CALLS"],"a") as f: f.write(json.dumps(args)+"\\n")
if "--password" in args: sys.exit(91)
if "enrich" in args:
 if "--password-env" not in args or os.environ.get("ZDS_WINRM_PASS")!="synthetic-password-sentinel": sys.exit(92)
 if os.environ.get("FIXTURE_ENRICH_FAIL"): sys.exit(3)
if "discover" in args and os.environ.get("FIXTURE_DISCOVER_FAIL"): sys.exit(3)
if "--output" in args:
 path=pathlib.Path(args[args.index("--output")+1])
 if os.environ.get("FIXTURE_MISSING_EXPORT"): sys.exit(0)
 path.write_text("%PDF-synthetic" if "pdf" in args else "{}")
elif "--json" in args:
 print("not json" if os.environ.get("FIXTURE_BAD_JSON") else "{}")
else: print("synthetic stage completed")
''')

    def write_executable(self, name, content):
        path = self.bin / name
        path.write_text(content)
        path.chmod(0o700)
        return path

    def run_script(self, *, binary=True, enrich=False, **changes):
        env = dict(self.env)
        env.update(changes)
        if enrich:
            env.update(ZDS_WINRM_USER="synthetic-user",
                       ZDS_WINRM_PASS="synthetic-password-sentinel")
        args = ["bash", str(SCRIPT), "--output-dir", str(self.output),
                "--target", "192.0.2.20", "--ports", "445,5985"]
        if binary:
            args += ["--binary", str(self.core)]
        return subprocess.run(args, env=env, capture_output=True, text=True, timeout=20)

    def test_all_stages_and_password_stays_out_of_argv(self):
        result = self.run_script(enrich=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("VALIDATION PASSED", result.stdout)
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertTrue(any("enrich" in args for args in calls))
        self.assertTrue(any("csaf" in args for args in calls))
        self.assertNotIn("synthetic-password-sentinel", self.calls.read_text())
        self.assertNotIn("synthetic-password-sentinel", result.stdout + result.stderr)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)

    def test_missing_explicit_binary_never_builds(self):
        result = self.run_script(binary=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("never builds", result.stdout)
        self.assertFalse(self.calls.exists())
        self.assertFalse(self.output.exists())

    def test_requested_enrichment_failure_is_not_warning_success(self):
        result = self.run_script(enrich=True, FIXTURE_ENRICH_FAIL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("VALIDATION FAILED", result.stdout)

    def test_json_success_exit_is_insufficient(self):
        result = self.run_script(FIXTURE_BAD_JSON="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("VALIDATION FAILED", result.stdout)

    def test_missing_export_success_is_insufficient(self):
        result = self.run_script(FIXTURE_MISSING_EXPORT="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("VALIDATION FAILED", result.stdout)

    def test_sqlite_failure_reaches_failed_summary(self):
        result = self.run_script(FIXTURE_DB_FAIL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("VALIDATION FAILED", result.stdout)

    def test_failed_command_survives_tee(self):
        result = self.run_script(FIXTURE_DISCOVER_FAIL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Host discovery failed", result.stdout)
        self.assertIn("VALIDATION FAILED", result.stdout)

    def test_existing_evidence_is_preserved(self):
        self.output.mkdir()
        marker = self.output / "preserved"
        marker.write_text("keep")
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(marker.read_text(), "keep")
        self.assertFalse(self.calls.exists())

    def test_partial_enrichment_credentials_fail(self):
        result = self.run_script(ZDS_WINRM_USER="synthetic-user")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.calls.exists())


if __name__ == "__main__":
    unittest.main()

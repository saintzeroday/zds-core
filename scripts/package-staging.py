#!/usr/bin/env python3
"""Build a local deterministic staging bundle, using vendored source only.

This does not run Core, install a service, access a provider, or deploy anything.
The existing Graph implementation and a reference catalog are explicit trusted
inputs. Live Graph ownership/acceptance state and runtime credentials are never
packaged. Output creation is exclusive; an existing artifact is never replaced.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import stat
import subprocess
import tarfile
import tempfile
import xml.etree.ElementTree as ET


PINNED_GO = "go1.26.8-X:nodwarf5"
PREFIX = "zds-core-staging"
ISOLATED_WRAPPER = b'''#!/bin/sh
# Network isolation only; source and disposable state remain on the local host.
set -eu
umask 077
if [ "$#" -eq 0 ]; then
  echo "usage: staging-isolated PROGRAM [ARGUMENT ...]" >&2
  exit 2
fi
for tool in unshare ip setpriv; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required Linux isolation tool unavailable" >&2
    exit 2
  }
done
exec unshare --user --map-current-user --net --keep-caps -- /bin/sh -c '
  set -eu
  ip link set lo up
  exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs -- "$@"
' staging-isolated "$@"
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def command(argv, cwd, env=None):
    return subprocess.check_output(argv, cwd=cwd, env=env, timeout=900)


def source_inventory(root):
    names = command(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], root)
    result = {}
    for name in sorted(set(names.decode().split("\0")) - {""}):
        path = root / name
        # Never read local credentials/databases. These paths are not build
        # inputs for this staging profile and are not bundle members.
        if path.name == ".env" or path.suffix.lower() in {".key", ".pem", ".p12", ".pfx", ".db", ".sqlite", ".sqlite3"}:
            continue
        if not path.exists():
            result[name] = {"deleted": True}
            continue
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or path.resolve() != path:
            raise ValueError("source inventory requires regular non-symlink files")
        result[name] = {"sha256": digest(path.read_bytes()), "mode": stat.S_IMODE(info.st_mode)}
    return result


def fixture_xml(source):
    # Reuse the repository's synthetic service fixture; select its first host,
    # drop declaration/stylesheet/MAC metadata and rebind to the staged TEST-NET
    # address. This is a deterministic fixture transformation, never a scan.
    original = ET.fromstring(source)
    host = original.find("host")
    if original.tag != "nmaprun" or host is None:
        raise ValueError("missing synthetic Nmap fixture host")
    for address in list(host.findall("address")):
        host.remove(address)
    host.insert(1, ET.Element("address", {"addr": "192.0.2.10", "addrtype": "ipv4"}))
    root = ET.Element("nmaprun", {"scanner": "nmap"})
    root.append(host)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True) + b"\n"


def archive_bytes(entries):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, (data, mode) in sorted(entries.items()):
            member = tarfile.TarInfo(PREFIX + "/" + name)
            member.size, member.mode, member.mtime = len(data), mode, 0
            member.uid = member.gid = 0
            member.uname = member.gname = ""
            archive.addfile(member, io.BytesIO(data))
    compressed = io.BytesIO()
    with gzip.GzipFile(fileobj=compressed, mode="wb", filename="", mtime=0, compresslevel=9) as output:
        output.write(raw.getvalue())
    return compressed.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--graph", type=Path, required=True)
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--go-version", default=PINNED_GO, help="explicit exact locally installed Go toolchain pin")
    parser.add_argument("--cache", type=Path, default=Path("/tmp/zds-staging-package-go-cache"))
    parser.add_argument("--include-production-hardening", action="store_true", help="include local qualification documentation; never declares production readiness")
    parser.add_argument("--verify-reproducible", action="store_true", help="build in two output directories and require identical binary bytes")
    args = parser.parse_args()
    root = args.source.resolve(strict=True)
    output = args.output.absolute()
    if output.is_relative_to(root):
        raise ValueError("package output must be outside the source checkout")
    if output.exists() or output.is_symlink():
        raise ValueError("output already exists")
    if output.suffixes[-2:] != [".tar", ".gz"]:
        raise ValueError("output must end in .tar.gz")
    if platform.system() != "Linux" or not args.go_version.startswith("go1.26."):
        raise ValueError("this profile requires Linux and an explicit Go 1.26 toolchain pin")
    env = dict(os.environ, GOMAXPROCS="2", GOCACHE=str(args.cache.resolve()),
               GOTOOLCHAIN="local", GOWORK="off", GOENV="off", GOPROXY="off", GOSUMDB="off",
               GOFLAGS="-mod=vendor -p=1", CGO_ENABLED="0", GOOS="linux", GOARCH="amd64",
               GOAMD64="v1", SOURCE_DATE_EPOCH="0")
    version = command(["go", "version"], root, env).decode().strip()
    if version.split()[2] != args.go_version:
        raise ValueError("installed Go toolchain does not match explicit version pin")
    before = source_inventory(root)
    source_sha = digest(encoded(before))
    head = command(["git", "rev-parse", "HEAD"], root).decode().strip()
    dirty = bool(command(["git", "status", "--porcelain=v1", "-uall"], root))
    build = ["go", "build", "-trimpath", "-buildvcs=false",
             "-ldflags=-buildid= -X main.version=staging-" + source_sha[:12]]
    with tempfile.TemporaryDirectory(prefix="zds-staging-package-") as tmp:
        binary_path = Path(tmp) / "first" / "zds-core"
        binary_path.parent.mkdir()
        subprocess.run([*build, "-o", str(binary_path), "."], cwd=root, env=env, check=True, timeout=900)
        binary = binary_path.read_bytes()
        if args.verify_reproducible:
            second = Path(tmp) / "second" / "zds-core"
            second.parent.mkdir()
            subprocess.run([*build, "-o", str(second), "."], cwd=root, env=env, check=True, timeout=900)
            if second.read_bytes() != binary:
                raise ValueError("binary reproducibility check failed")
    if before != source_inventory(root):
        raise ValueError("source changed during package build")
    graph = args.graph.read_bytes()
    catalog = args.catalog.read_bytes()
    # Validate the catalog through existing Graph code, not a parallel schema.
    import importlib.util
    import sys
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("staging_package_graph", args.graph)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.validate_catalog(json.loads(catalog))
    if args.graph.read_bytes() != graph or args.catalog.read_bytes() != catalog:
        raise ValueError("Graph inputs changed during package build")
    nmap_source = (root / "fixtures/nmap_service_small.xml").read_bytes()
    entries = {
        "bin/zds-core": (binary, 0o755),
        "bin/staging-isolated": (ISOLATED_WRAPPER, 0o755),
        "graph/project_graph.py": (graph, 0o644),
        "graph/capabilities.reference.json": (catalog, 0o644),
        "docs/DEPLOYMENT.md": ((root / "docs/staging/DEPLOYMENT.md").read_bytes(), 0o644),
        "docs/staging.env.example": ((root / "docs/staging/staging.env.example").read_bytes(), 0o644),
        "docs/CONNECTORS.md": ((root / "connector/staging/README.md").read_bytes(), 0o644),
        "docs/LICENSES.md": ((root / "LICENSES.md").read_bytes(), 0o644),
        "fixtures/nmap-service.xml": (fixture_xml(nmap_source), 0o644),
        "fixtures/network-assurance.json": ((root / "connector/networkassurance/testdata/ios-report.json").read_bytes(), 0o644),
        "SOURCE_SHA256.json": (encoded(before), 0o644),
    }
    if args.include_production_hardening:
        for document in sorted((root / "docs/production").glob("*.md")):
            entries["docs/production/" + document.name] = (document.read_bytes(), 0o644)
    # Include only this wave's scenario if present; never package/replay the
    # prior local-runtime runner as the staging scenario.
    scenario = root / "scripts/staging-scenario.py"
    if scenario.is_file():
        entries["scripts/staging-scenario.py"] = (scenario.read_bytes(), 0o755)
    manifest = {
        "format": "zds-staging-bundle-v1", "profile": "disposable-staging-local",
        "source_head": head, "source_dirty": dirty, "source_sha256": source_sha,
        "production_hardening_included": args.include_production_hardening,
        "production_ready": False,
        "source_inventory_scope": "nonignored Git source, excluding credential/datastore filename suffixes",
        "go_version": version, "build_flags": build[1:],
        "build_environment": {key: env[key] for key in ["GOTOOLCHAIN", "GOWORK", "GOENV", "GOPROXY", "GOSUMDB", "GOFLAGS", "CGO_ENABLED", "GOOS", "GOARCH", "GOAMD64", "SOURCE_DATE_EPOCH"]},
        "binary_reproducibility_checked": args.verify_reproducible,
        "nmap_fixture_provenance": {"source": "fixtures/nmap_service_small.xml", "sha256": digest(nmap_source), "transformation": "first synthetic host; remove MAC and declarations; pin192.0.2.10"},
        "graph_catalog_use": "reference only; current parent-approved source mapping and ownership required at admission",
        "files": {name: {"sha256": digest(data), "mode": mode} for name, (data, mode) in sorted(entries.items())},
    }
    entries["MANIFEST.json"] = (encoded(manifest), 0o644)
    entries["SHA256SUMS"] = (("".join(digest(data) + "  " + name + "\n" for name, (data, _) in sorted(entries.items()))).encode(), 0o644)
    if before != source_inventory(root):
        raise ValueError("source changed during bundle assembly")
    artifact = archive_bytes(entries)
    with output.open("xb") as handle:
        handle.write(artifact)
    print(json.dumps({"artifact": str(output), "sha256": digest(artifact),
                      "binary_sha256": digest(binary), "source_sha256": source_sha,
                      "binary_reproducibility_checked": args.verify_reproducible,
                      "deployed": False}, sort_keys=True))


if __name__ == "__main__":
    main()

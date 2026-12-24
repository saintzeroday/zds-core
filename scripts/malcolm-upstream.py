#!/usr/bin/env python3
"""Prepare or verify the optional upstream source without changing an installation."""
import argparse
import json
from pathlib import Path
import subprocess

REPOSITORY = "https://github.com/cisagov/Malcolm.git"
VERSION = "v26.10.0"
COMMIT = "c6160d8e3101c017a45df9d40504ece3da047f43"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "verify"])
    parser.add_argument("--directory", type=Path,
                        default=Path(__file__).resolve().parents[3] / "zds-malcolm" / "upstream")
    args = parser.parse_args()
    root = args.directory.absolute()
    if root.is_symlink():
        raise SystemExit("upstream path must not be a symlink")
    if not root.exists():
        if args.action != "prepare":
            raise SystemExit("upstream source is not prepared")
        subprocess.run(["git", "clone", "--filter=blob:none", "--depth", "1",
                        "--branch", VERSION, REPOSITORY, str(root)], check=True)
    revision = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    if revision != COMMIT:
        raise SystemExit("upstream revision differs from the pinned baseline; existing files preserved")
    dirty = subprocess.check_output(["git", "-C", str(root), "status", "--porcelain",
                                     "--untracked-files=no"], text=True)
    if dirty:
        raise SystemExit("upstream tracked files differ from the baseline; existing files preserved")
    print(json.dumps({"repository": REPOSITORY, "version": VERSION,
                      "commit": revision, "directory": str(root), "verified": True}))


if __name__ == "__main__":
    main()

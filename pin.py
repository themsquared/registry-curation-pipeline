#!/usr/bin/env python3
"""Approve a manifest into the registry's pinned allowlist by content hash.

This is the "pin" half of scan -> pin -> verify: a manifest only gets pinned
after it scans clean, and once pinned, any future change to its content
(a "rug pull") is caught by verify.py, not silently re-served.
"""
import hashlib
import json
import sys
from pathlib import Path

ALLOWLIST = Path(__file__).parent / "approved.json"


def content_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv):
    if len(argv) < 2:
        print("usage: pin.py <manifest.json> [--force]", file=sys.stderr)
        return 2
    path = Path(argv[1])
    force = "--force" in argv[2:]

    data = json.loads(path.read_text())
    name = data.get("name", path.stem)

    allow = json.loads(ALLOWLIST.read_text()) if ALLOWLIST.exists() else {}
    digest = content_hash(path)

    if name in allow and allow[name]["sha256"] != digest and not force:
        print(f"REFUSE pin for {name}: content changed since last approval")
        print(f"       old sha256: {allow[name]['sha256']}")
        print(f"       new sha256: {digest}")
        print("       re-run with --force only after re-reviewing the diff")
        return 1

    allow[name] = {"sha256": digest, "manifest": path.name}
    ALLOWLIST.write_text(json.dumps(allow, indent=2, sort_keys=True) + "\n")
    print(f"PINNED {name}  sha256={digest[:16]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

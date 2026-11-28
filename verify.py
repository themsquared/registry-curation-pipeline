#!/usr/bin/env python3
"""Re-check every manifest on disk against the pinned allowlist.

Run this at serve-time (or in CI before a registry sync). A manifest that
isn't pinned yet needs scan.py + pin.py first. A manifest that IS pinned but
whose on-disk content no longer matches its pinned hash is a rug pull: the
registry entry changed after a human approved it, and that is exactly the
RubyGems .yardopts pattern (benign at publish time, hostile after).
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
        print("usage: verify.py <manifests-dir>", file=sys.stderr)
        return 2
    manifest_dir = Path(argv[1])
    allow = json.loads(ALLOWLIST.read_text()) if ALLOWLIST.exists() else {}

    exit_code = 0
    for path in sorted(manifest_dir.glob("*.json")):
        data = json.loads(path.read_text())
        name = data.get("name", path.stem)
        digest = content_hash(path)

        if name not in allow:
            exit_code = 1
            print(f"UNPINNED  {name}  ({path.name}) — run scan.py then pin.py before serving")
            continue

        if allow[name]["sha256"] != digest:
            exit_code = 1
            print(f"RUG-PULL  {name}  ({path.name}) — content changed since pin")
            print(f"          pinned sha256:  {allow[name]['sha256']}")
            print(f"          current sha256: {digest}")
            continue

        print(f"OK        {name}  ({path.name}) — matches pinned hash")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

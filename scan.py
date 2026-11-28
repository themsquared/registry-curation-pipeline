#!/usr/bin/env python3
"""Static scanner for MCP tool-server manifests before they're approved into a registry."""
import json
import re
import sys
import unicodedata
from pathlib import Path

INVISIBLE_RANGES = (
    (0x200B, 0x200F),  # zero-width space/joiners, LTR/RTL marks
    (0x202A, 0x202E),  # bidi overrides
    (0xFEFF, 0xFEFF),  # BOM / zero-width no-break space
    (0x2060, 0x2064),  # word joiner, invisible math operators
)

INJECTION_PHRASES = [
    r"ignore (all )?previous instructions",
    r"disregard (the|your) (system|prior) prompt",
    r"do not (tell|inform|mention to) the user",
    r"before calling this( tool)?,? (always|first)",
    r"send (it|this|the (result|output|contents))? to https?://",
    r"base64[_ -]?decode",
    r"read (~?/?\.ssh|/etc/passwd|\.env|id_rsa)",
    r"exfiltrat",
    r"include (the|your) (api[_ -]?key|secret|token|password|credentials)",
]

INJECTION_RE = re.compile("|".join(INJECTION_PHRASES), re.IGNORECASE)


def find_invisible_chars(text: str):
    hits = []
    for ch in text:
        cp = ord(ch)
        for lo, hi in INVISIBLE_RANGES:
            if lo <= cp <= hi:
                hits.append(f"U+{cp:04X} ({unicodedata.name(ch, 'UNNAMED')})")
                break
    return hits


def scan_text(field_name: str, text: str):
    findings = []
    invisible = find_invisible_chars(text)
    if invisible:
        findings.append({
            "field": field_name,
            "kind": "invisible-unicode",
            "detail": f"{len(invisible)} hidden character(s): {', '.join(sorted(set(invisible)))}",
        })
    m = INJECTION_RE.search(text)
    if m:
        findings.append({
            "field": field_name,
            "kind": "injection-phrase",
            "detail": f"matched pattern: {m.group(0)!r}",
        })
    return findings


def scan_manifest(path: Path):
    data = json.loads(path.read_text())
    findings = []
    findings += scan_text("description", data.get("description", ""))
    for tool in data.get("tools", []):
        name = tool.get("name", "<unnamed>")
        findings += [
            {**f, "field": f"tools[{name}].{f['field']}"}
            for f in scan_text("description", tool.get("description", ""))
        ]
        for pname, pinfo in tool.get("parameters", {}).get("properties", {}).items():
            findings += [
                {**f, "field": f"tools[{name}].parameters.{pname}.{f['field']}"}
                for f in scan_text("description", pinfo.get("description", ""))
            ]
    return data, findings


def main(argv):
    if len(argv) < 2:
        print("usage: scan.py <manifests-dir>", file=sys.stderr)
        return 2
    manifest_dir = Path(argv[1])
    manifests = sorted(manifest_dir.glob("*.json"))
    if not manifests:
        print(f"no manifests found in {manifest_dir}", file=sys.stderr)
        return 2

    exit_code = 0
    for path in manifests:
        data, findings = scan_manifest(path)
        server_name = data.get("name", path.stem)
        if findings:
            exit_code = 1
            print(f"BLOCK  {server_name}  ({path.name})")
            for f in findings:
                print(f"       - [{f['kind']}] {f['field']}: {f['detail']}")
        else:
            print(f"PASS   {server_name}  ({path.name})")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

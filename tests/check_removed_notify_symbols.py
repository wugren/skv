#!/usr/bin/env python3
"""Fail when production Rust code still uses migrated notification interfaces."""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "skv-server" / "src"

PATTERNS = [
    (re.compile(r"\bLoginAudit\s*\("), "old LoginAudit tuple constructor"),
    (
        re.compile(r"key_json\(\s*&key\s*,\s*Some\(0\)\s*,\s*now(?:_secs)?\s*\)"),
        "old three-argument key_json call",
    ),
    (
        re.compile(
            r"match\s+sign_inner\s*\(\s*request\s*,\s*&service\s*,\s*&grant\s*,\s*ip\s*,\s*started\s*\)\s*\.await"
        ),
        "old single-result sign_inner call shape",
    ),
]


def production_files() -> list[Path]:
    files = []
    for path in sorted(SOURCE.rglob("*.rs")):
        parts = set(path.relative_to(SOURCE).parts[:-1])
        name = path.name
        if parts & {"tests", "test", "__tests__"}:
            continue
        if name in {"tests.rs", "test.rs"} or name.endswith("_tests.rs") or name.endswith("_test.rs"):
            continue
        files.append(path)
    return files


def main() -> int:
    findings: list[str] = []
    files = production_files()
    if not files:
        print("check_removed_notify_symbols: no production Rust files found", file=sys.stderr)
        return 2
    for path in files:
        text = path.read_text(encoding="utf-8")
        relative = path.relative_to(ROOT).as_posix()
        for pattern, label in PATTERNS:
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                findings.append(f"{relative}:{line}: {label}")
    if findings:
        print("\n".join(findings), file=sys.stderr)
        return 1
    print(f"check_removed_notify_symbols: scanned {len(files)} production files; no old symbols found")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

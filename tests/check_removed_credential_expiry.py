#!/usr/bin/env python3
"""Fail if the removed per-credential expiry route or UI action reappears in production code."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
PRODUCTION = [
    ROOT / "src/skv-server/src/admin_api/client_credentials.rs",
    ROOT / "src/skv-server/console/clients.js",
]
FORBIDDEN = ("expiry_route", "update_expiry", '"/expiry"', '/expiry"', 'data-action="expiry"')

bad = []
for path in PRODUCTION:
    text = path.read_text(encoding="utf-8")
    for token in FORBIDDEN:
        if token in text:
            bad.append(f"{path.relative_to(ROOT)}: {token}")
if bad:
    print("\n".join(bad), file=sys.stderr)
    sys.exit(1)
print("removed expiry route has no production references")

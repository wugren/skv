#!/usr/bin/env python3
"""Fail if removed sign-log reason references reappear in production code or console locales."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
PRODUCTION = [
    ROOT / "src/skv-server/src/logging/mod.rs",
    ROOT / "src/skv-server/src/agent_api/mod.rs",
    ROOT / "src/skv-server/src/admin_api/sign_logs.rs",
    ROOT / "src/skv-server/console/reports.js",
    *sorted((ROOT / "src/skv-server/console/locales").glob("*.js")),
]
FORBIDDEN = ("key_unavailable", "KeyUnavailable", "密钥不可用")

bad = []
for path in PRODUCTION:
    text = path.read_text(encoding="utf-8")
    for token in FORBIDDEN:
        if token in text:
            bad.append(f"{path.relative_to(ROOT)}: {token}")
if bad:
    print("\n".join(bad), file=sys.stderr)
    sys.exit(1)
print("removed key_unavailable reason has no production or console references")

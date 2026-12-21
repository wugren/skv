"""Scan production consumers and module docs for old wire-contract references."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

REQUIRED = {
    "src/skv-server/console/ui.js": [
        "login_nonce",
        "skv-login-v1/server-proof",
        "proof_public_key",
        "X-SKV-Refresh-Nonce",
        "skv-refresh-v1",
        "/api/admin/v1/secure-channel",
        "crypto.subtle", "channel.transfer(",
    ],
    "docs/modules/ssh-agent.md": [
        "login_nonce",
        "proof_public_key",
        "X-SKV-Refresh-Nonce",
        "/api/admin/v1/secure-channel",
        "operation_completed", "vault.backup.v2", "vault.restore", "已移除", "32 MiB",
    ],
    "src/skv-server/src/account/contract.rs": [
        "login_nonce",
        "x-skv-refresh-nonce",
        "LoginBody",
    ],
    "src/skv-server/src/account/manager.rs": [
        "skv-login-v1/server-proof",
        "skv-refresh-v1",
    ],
    "src/skv-server/src/admin_api/channel.rs": [
        "vault.initialize", "vault.unlock", "vault.backup.v2", "vault.restore", "self.identity(session)",
    ],
    "src/skv-server/src/transport_http.rs": ["/api/admin/v1/secure-channel"],
    "src/tls-wasm/js/secure-channel.js": ["SecureChannel", "TlsClient", "async transfer("],
    "src/skv-server/console/keys.js": ["transferVault('backup'", "transferVault('restore'"],
}

FORBIDDEN = [
    (re.compile(r"\bvault\.backup\b(?!\.v2\b)"), "retired single-passphrase backup"),
    (re.compile(r"/vault/(?:backups|restores)\b|struct\s+(?:BackupBody|RestoreBody)\b"), "retired vault POST"),
    (re.compile(r"skv-unlock-v1|/vault/unlock(?:/challenges)?|/unlock/challenges|ChallengeService|open_envelope"), "retired unlock transport"),
    (re.compile(r'"timestamp"\s*:\s*0\b'), "legacy timestamp zero login payload"),
    (re.compile(r"struct\s+UnlockBody"), "legacy plaintext vault unlock body"),
    (
        re.compile(r"接受非空且不超过 1024 字节的\s*`passphrase`"),
        "legacy plaintext unlock documentation",
    ),
]

SCAN_GLOBS = [
    "src/skv-server/console/*.js",
    "src/skv-server/src/account/*.rs",
    "src/skv-server/src/admin_api/**/*.rs",
    "src/skv-server/src/transport_http.rs",
    "src/tls-wasm/js/*.js",
    "src/tls-server/src/*.rs",
    "src/skv-server/tests/**/*.rs",
    "src/skv-server/tests/*.mjs",
    "tests/*.mjs",
    "tests/*.cjs",
    "src/skv-server/src/admin_api/vault/*.rs",
    "src/skv-server/src/key_management/session.rs",
    "docs/modules/ssh-agent.md",
]


def main() -> int:
    errors: list[str] = []
    for relative, markers in REQUIRED.items():
        path = ROOT / relative
        if not path.is_file():
            errors.append(f"missing required consumer file: {relative}")
            continue
        text = path.read_text(encoding="utf-8")
        for marker in markers:
            if marker not in text:
                errors.append(f"{relative}: missing migrated contract marker {marker!r}")
    scanned = sorted({path for pattern in SCAN_GLOBS for path in ROOT.glob(pattern)})
    for path in scanned:
        text = path.read_text(encoding="utf-8")
        relative = path.relative_to(ROOT).as_posix()
        if relative.endswith("/integration/vault.rs"):
            text = re.sub(r"(?ms)^async fn t058_retired_backup\b.*?^}", "", text)
        if relative.endswith("/integration/vault_unlock.rs"):
            # Only this negative case may send the removed requests.
            text = re.sub(r"(?ms)^async fn t005_retired_routes\b.*?^}", "", text)
        if relative.endswith(("/integration.rs", "/integration/vault.rs")):
            text = re.sub(r"(?ms)^async fn retired_vault_http_routes\b.*?^}", "", text)
        if relative == "docs/modules/ssh-agent.md":
            text = re.sub(r"(?m)^旧版 .*已移除，调用方须与服务端一起升级。", "", text)
        for pattern, reason in FORBIDDEN:
            if pattern.search(text):
                errors.append(f"{relative}: {reason}")
    if errors:
        for error in errors:
            print(f"wire-migration: {error}", file=sys.stderr)
        return 1
    print(f"wire-migration: checked {len(scanned)} consumer files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

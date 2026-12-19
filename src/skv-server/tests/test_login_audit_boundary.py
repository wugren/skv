"""Check the login listener migration and explicit storage ownership."""

from pathlib import Path
import re


workspace = Path(__file__).resolve().parents[2]
server = workspace / "skv-server" / "src"
errors = []
for package in ("skv-server", "skv-shim"):
    for source in (workspace / package).rglob("*.rs"):
        relative = source.relative_to(workspace)
        if "target" in relative.parts:
            continue
        text = source.read_text(encoding="utf-8")
        if re.search(r"(?<!async )\bfn\s+on_login\s*\(", text):
            errors.append(f"{relative} still defines synchronous on_login")
        if not source.is_relative_to(server) or "tests" in relative.parts or source.name == "tests.rs":
            continue
        if source.is_relative_to(server / "account") and re.search(r"\baudit::|\bAuditLog\b", text):
            errors.append(f"{relative} couples account to audit")
        if source != server / "storage.rs" and re.search(
            r"\bSqlitePoolOptions\b|\bSqlitePool::connect|\bAuditLog::open\(", text
        ):
            errors.append(f"{relative} creates a separate pool or audit log")
        if source.is_relative_to(server / "admin_api") and re.search(
            r"\b(?:LoginSender|mpsc|try_send|spawn|consume)\b", text
        ):
            errors.append(f"{relative} still dispatches audit writes in the background")

if errors:
    raise SystemExit("\n".join(errors))
print("Login listener migration and storage boundaries verified")

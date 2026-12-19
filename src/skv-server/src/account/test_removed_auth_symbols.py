"""Check that consumers cannot fall back to the replaced local auth API."""

from pathlib import Path
import re


pattern = re.compile(
    r"\b(?:AdminTokenService|verify_request_token|bearer_token|AdminRoutes|RegisteredRoute|"
    r"AdminAuthHttp|HyperRegistration|LibraryReply|AdminAuthEvent(?:Sink)?|"
    r"AdminAuthOperation|AdminAuthOutcome|trusted_source)\b|\benum\s+Endpoint\b"
)
legacy_proxy_config = re.compile(r"\btrusted_proxy_ips\b")
root = Path(__file__).resolve().parents[3]
errors = []
for package in (root / "skv-server", root / "skv-shim"):
    for source in package.rglob("*.rs"):
        if "target" in source.relative_to(package).parts:
            continue
        text = source.read_text(encoding="utf-8")
        old_dispatch = source.parent.name == "account" and re.search(r"\bfn\s+(?:handle\s*<|mount\s*\()", text)
        old_proxy = "tests" not in source.relative_to(package).parts and legacy_proxy_config.search(text)
        if pattern.search(text) or old_dispatch or old_proxy:
            errors.append(source)
if errors:
    raise SystemExit("obsolete account API references: " + ", ".join(map(str, errors)))
print("no obsolete account API references")

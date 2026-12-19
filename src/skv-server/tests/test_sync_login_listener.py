"""T-007. Compile an external synchronous listener against the tested library."""

import json
import os
from pathlib import Path
import subprocess
import tempfile


SOURCE = """
use skv_server::account::{LoginEvent, LoginEventListener};

struct Legacy;
impl LoginEventListener for Legacy {
    fn on_login(&self, _: LoginEvent) {}
}
"""


def main():
    workspace = Path(__file__).resolve().parents[2]
    target = Path(os.environ.get("CARGO_TARGET_DIR", workspace / "target")).resolve()
    deps = target / "debug" / "deps"
    # The preceding public registration test builds the library in the test profile.
    library = max(deps.glob("libskv_server-*.rlib"), key=lambda p: p.stat().st_mtime_ns, default=None)
    contract = workspace / "skv-server" / "src" / "account" / "events.rs"
    if library is None or library.stat().st_mtime_ns < contract.stat().st_mtime_ns:
        raise SystemExit("Build the login_listener integration test first")

    with tempfile.TemporaryDirectory() as work:
        result = subprocess.run(
            [
                "rustc", "--edition=2024", "--crate-name=legacy_listener", "--crate-type=lib",
                "--emit=metadata", "--error-format=json", "--extern", f"skv_server={library}",
                "-L", f"dependency={deps}", "-",
            ],
            cwd=work, input=SOURCE, capture_output=True, encoding="utf-8", timeout=60,
        )
    if result.returncode == 0:
        raise SystemExit("The obsolete synchronous listener unexpectedly compiled")
    diagnostics = [json.loads(line) for line in result.stderr.splitlines()]
    errors = [d for d in diagnostics if d.get("level") == "error" and d.get("code")]
    if (
        len(errors) != 1
        or errors[0]["code"]["code"] not in {"E0195", "E0053"}
        or "on_login" not in errors[0]["message"]
    ):
        raise SystemExit(f"Expected only an on_login signature mismatch\n{result.stderr}")
    print("Synchronous on_login rejected", errors[0]["code"]["code"])


if __name__ == "__main__":
    main()

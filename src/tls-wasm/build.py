"""Build one self-contained browser package from the locked Rust dependencies."""

import json
import sys
from pathlib import Path
import shutil
import subprocess
import tempfile

from wasm_tools import TARGET, ToolError, prepare_tools


ROOT = Path(__file__).resolve().parent
PKG = ROOT / "pkg"


def build():
    env, bindgen = prepare_tools()
    result = subprocess.run(
        ["cargo", "build", "--locked", "--release", "--target", TARGET,
         "--message-format=json-render-diagnostics", "-p", "tls-wasm"],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, check=True,
    )
    # Ask Cargo for the artifact location, including custom target directories.
    [binary] = [
        path for event in map(json.loads, result.stdout.splitlines())
        if event["reason"] == "compiler-artifact" and event["target"]["name"] == "tls_wasm"
        for path in event["filenames"] if path.endswith(".wasm")
    ]
    PKG.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=PKG) as temp:
        subprocess.run(
            [bindgen, binary,
             "--target", "web", "--out-name", "tls", "--out-dir", temp, "--no-typescript"],
            check=True,
        )
        shutil.copyfile(ROOT / "js" / "secure-channel.js", Path(temp) / "secure-channel.js")
        for name in ("secure-channel.js", "tls.js", "tls_bg.wasm"):
            source = Path(temp) / name
            if not source.stat().st_size:
                raise ValueError(f"empty asset: {name}")
            source.replace(PKG / name)


if __name__ == "__main__":
    try:
        build()
    except (ToolError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"WASM build failed: {error}")

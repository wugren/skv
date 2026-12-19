"""Build the browser package before compiling the server that embeds it."""

import argparse
from pathlib import Path
import shutil
import subprocess
import sys


SRC = Path(__file__).resolve().parents[1] / "src"
CLIENT = SRC / "tls-wasm"
DEST = SRC / "skv-server" / "console" / "wasm"
ASSETS = ("secure-channel.js", "tls.js", "tls_bg.wasm")


def package():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets-only", action="store_true", help="skip the native build")
    parser.add_argument("--debug", action="store_true", help="use the debug server profile")
    args = parser.parse_args()

    DEST.mkdir(exist_ok=True)
    if DEST.is_symlink() or DEST.resolve() != DEST:
        raise ValueError("unexpected asset directory link")
    # Invalidate any previous embed inputs before attempting the new build.
    # A failed build or copy must also prevent a later direct Cargo build.
    for name in ASSETS:
        (DEST / name).unlink(missing_ok=True)
    result = subprocess.run([sys.executable, CLIENT / "build.py"])
    if result.returncode:
        sys.exit(result.returncode)
    try:
        for name in ASSETS:
            shutil.copyfile(CLIENT / "pkg" / name, DEST / name)
    except OSError:
        for name in ASSETS:
            (DEST / name).unlink(missing_ok=True)
        raise

    if not args.assets_only:
        command = ["cargo", "build", "--locked", "-p", "skv-server"]
        if not args.debug:
            command.append("--release")
        subprocess.run(command, cwd=SRC, check=True)


if __name__ == "__main__":
    package()

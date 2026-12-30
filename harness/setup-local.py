"""Initialize the local Harness task index for this working copy."""

import argparse
from pathlib import Path
import subprocess
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="unreleased")
    args = parser.parse_args()
    harness = Path(__file__).resolve().parent
    return subprocess.call([
        sys.executable, str(harness / "scripts" / "task-index.py"),
        "--root", str(harness.parent), "init", "--version", args.version,
    ])


if __name__ == "__main__":
    raise SystemExit(main())

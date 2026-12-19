"""Restore local Harness templates without overwriting existing task state."""

import argparse
from pathlib import Path
import subprocess
import sys


def seed(source: Path, target: Path, *, version: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    content = source.read_bytes()
    if source.name == "task.yaml":
        content = content.replace(b"__HARNESS_VERSION__", version.encode("ascii"))
    try:
        with target.open("xb") as file:
            file.write(content)
    except FileExistsError:
        if not target.is_file():
            raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="unreleased")
    args = parser.parse_args()
    harness = Path(__file__).resolve().parent
    root = harness.parent
    local = root / ".harness"
    templates = harness / "templates"

    # task-index.py validates the version and is the sole index writer.
    result = subprocess.run([
        sys.executable, str(harness / "scripts" / "task-index.py"),
        "--root", str(root), "init", "--version", args.version,
    ])
    if result.returncode:
        return result.returncode

    seed(templates / "change.md", local / "changes" / "_template.md", version=args.version)
    destination = local / "tasks" / args.version / "modules" / "_template"
    for source in sorted((templates / "task-packet").iterdir()):
        if source.suffix in {".md", ".yaml"} and source.is_file():
            seed(source, destination / source.name, version=args.version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

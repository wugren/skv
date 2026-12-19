"""WSL runner for administrator key API and key store tests."""
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[5]
TARGET = os.environ.get("SKV_TEST_TARGET", "/tmp/ssh-agent-018-target")


def command(*more):
    return [
        "cargo", "test", "--locked", "--release", "-p", "skv-server",
        "--manifest-path", str(ROOT / "src" / "Cargo.toml"),
        "--bin", "skv-server", "--target-dir", TARGET, *more,
    ]


def run(mode):
    if mode in {"all", "store"}:
        subprocess.run(
            command("key_management::", "--", "--test-threads=2"),
            check=True,
        )
    if mode in {"all", "keys"}:
        subprocess.run(
            command(
                "admin_api::login::tests::integration::keys::",
                "--",
                "--test-threads=1",
            ),
            check=True,
        )


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    if mode not in {"all", "store", "keys"}:
        raise SystemExit("expected all, store or keys")
    if os.name == "nt":
        distribution = os.environ.get("SKV_TEST_WSL", "Ubuntu-24.04")
        prefix = ["wsl.exe", "-d", distribution, "--exec"]
        path = subprocess.check_output(
            prefix + ["wslpath", "-a", str(Path(__file__).resolve())],
            text=True,
        ).strip()
        subprocess.run(prefix + ["python3", path, mode], check=True)
    elif not sys.platform.startswith("linux"):
        raise SystemExit("key API integration tests require Linux")
    else:
        # wsl.exe --exec does not read profile scripts that add rustup to PATH.
        os.environ["PATH"] = f"{Path.home() / '.cargo/bin'}:{os.environ.get('PATH', '')}"
        run(mode)


if __name__ == "__main__":
    main()

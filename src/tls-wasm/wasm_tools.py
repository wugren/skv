"""Resolve WASM build tools locally. Only an interactive user can authorize installs."""

import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request


ROOT = Path(__file__).resolve().parent
TARGET = "wasm32-unknown-unknown"
WINDOWS_X64 = os.name == "nt" and platform.machine().lower() in ("amd64", "x86_64")
CACHE = Path(os.path.abspath(os.environ.get("LOCALAPPDATA") or Path.home() / ".cache")) / "ssh-agent" / "tools"
LLVM = "21.1.8"
# Upstream release assets. Update the archive digest together with its version.
LLVM_ARCHIVE = f"clang+llvm-{LLVM}-x86_64-pc-windows-msvc.tar.xz"
LLVM_SHA = "749d22f565fcd5718dbed06512572d0e5353b502c03fe1f7f17ee8b8aca21a47"
BINDGEN_SHA = {
    "0.2.130": "844d23f1b56097549b936dd2e0d561fadebc1e8c9e985d5068b6b919654104ad",
}


class ToolError(Exception):
    pass


def probe(command, *args):
    try:
        result = subprocess.run([command, *args], cwd=ROOT, capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout.decode(errors="replace").strip() if result.returncode == 0 else ""


def has_target():
    lib = probe("rustc", "--print", "target-libdir", "--target", TARGET)
    return bool(lib and any(Path(lib).glob("libstd-*.rlib")))


def find_tool(name, variables, cached, valid):
    # Probe from ROOT, but interpret relative paths at the caller and keep tool aliases.
    def locate(command, directory=None):
        path = shutil.which(command, path=directory)
        if path:
            path = os.path.abspath(path)
            if valid(path):
                return path
        return None

    for key in variables:
        if key in os.environ:
            path = locate(os.environ[key])
            if not path:
                raise ToolError(f"Invalid {key}. Fix the path to a compatible {name} or unset {key}.")
            return path
    # A host-only clang can precede a WASM-enabled one on Windows.
    for directory in [*os.get_exec_path(), str(cached)]:
        path = locate(name, directory) if directory else None
        if path:
            return path
    return None


def confirm(plans):
    print("Missing WASM build tools:", file=sys.stderr)
    for description, manual in plans:
        print(f"  {description}\n    Manual: {manual}", file=sys.stderr)
    if sys.stdin and sys.stdin.isatty() and sys.stderr.isatty():
        print("Download and install the listed tools now? [y/N] ", end="", flush=True, file=sys.stderr)
        try:
            if input().strip().lower() in ("y", "yes"):
                return
        except (EOFError, KeyboardInterrupt, OSError):
            pass
    raise ToolError("Installation cancelled. Install the tools listed above manually and retry.")


def unpack_release(url, expected, stage):
    digest = hashlib.sha256()
    archive = stage / "download"
    with urllib.request.urlopen(url, timeout=60) as response, archive.open("wb") as output:
        while chunk := response.read(1024 * 1024):
            digest.update(chunk)
            output.write(chunk)
    if digest.hexdigest() != expected:
        raise ToolError("SHA-256 verification failed. Discarding download. Check the source and retry.")
    # Both pinned Windows archives have one top-level directory. Use Windows' bsdtar.
    tar = Path(os.environ["SystemRoot"]) / "System32" / "tar.exe"
    subprocess.run([tar, "-xf", archive, "-C", stage, "--strip-components", "1"], check=True)
    archive.unlink()


def install(destination, installer, validate):
    print(f"Installing {destination.name} ...", file=sys.stderr, flush=True)
    CACHE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CACHE) as temp:
        stage = Path(temp) / "tools"
        stage.mkdir()
        installer(stage)
        if not validate(stage):
            raise ToolError(f"Invalid {destination.name} installation. Check the tools listed above.")
        # Only publish complete tool directories. Never replace an existing install.
        try:
            stage.rename(destination)
        except OSError:
            if not validate(destination):
                raise ToolError(f"Cannot publish {destination}. Check permissions or remove the damaged cache.")


def prepare_tools():
    pin = re.search(r'(?m)^wasm-bindgen\s*=\s*"=(\d+\.\d+\.\d+)"',
                    (ROOT / "Cargo.toml").read_text("utf-8"))
    if not pin:
        raise ToolError("Expected an exact wasm-bindgen version in tls-wasm/Cargo.toml.")
    version = pin[1]
    cli_dir = CACHE / f"wasm-bindgen-{version}"
    llvm_dir = CACHE / f"llvm-{LLVM}"
    cli_bin = cli_dir if WINDOWS_X64 else cli_dir / "bin"
    for command in ("rustc", "cargo"):
        if not shutil.which(command):
            raise ToolError(f"Install Rust and add {command} to PATH before building.")

    def valid_cli(path):
        return probe(path, "--version") == f"wasm-bindgen {version}"

    def valid_clang(path):
        return "wasm32" in probe(path, "--print-targets")

    def valid_ar(path):
        # LLVM's version banner is shared by tools with different operations.
        return ("LLVM Archiver" in probe(path, "--help")
                or probe(path, "--version").startswith("GNU ar "))

    cli = find_tool("wasm-bindgen", ["WASM_BINDGEN"], cli_bin, valid_cli)
    clang = find_tool("clang", ["CC_" + TARGET, "CC_wasm32_unknown_unknown"], llvm_dir / "bin", valid_clang)
    ar = find_tool("llvm-ar", ["AR_" + TARGET, "AR_wasm32_unknown_unknown"], llvm_dir / "bin", valid_ar)
    missing_target = not has_target()
    plans = []
    if missing_target:
        if not shutil.which("rustup"):
            raise ToolError(f"Install {TARGET} for the current Rust toolchain or install rustup.")
        plans.append((f"{TARGET} via rustup -> current Rust toolchain ({probe('rustc', '-V')})",
                      f"rustup target add {TARGET}"))
    if not cli:
        manual = f"cargo install wasm-bindgen-cli --version ={version} --locked"
        if WINDOWS_X64 and version not in BINDGEN_SHA:
            raise ToolError(f"No verified Windows archive for {version}. Run: {manual}")
        source = "github.com/wasm-bindgen/wasm-bindgen" if WINDOWS_X64 else "Cargo registry"
        plans.append((f"wasm-bindgen {version} from {source} -> {cli_dir}", manual))
    if not clang or not ar:
        if not WINDOWS_X64:
            raise ToolError("Install LLVM with wasm32-capable clang and llvm-ar on PATH.")
        plans.append((f"LLVM {LLVM} (943 MB) from github.com/llvm/llvm-project -> {llvm_dir}",
                      "Install LLVM with wasm32 clang and llvm-ar on PATH."))

    if plans:
        confirm(plans)
    if missing_target:
        subprocess.run(["rustup", "target", "add", TARGET], cwd=ROOT, check=True)
        if not has_target():
            raise ToolError(f"rustup did not add {TARGET} to the active rustc. Check your toolchain.")
    if not cli:
        if WINDOWS_X64:
            url = (f"https://github.com/wasm-bindgen/wasm-bindgen/releases/download/{version}/"
                   f"wasm-bindgen-{version}-x86_64-pc-windows-msvc.tar.gz")
            install(cli_dir, lambda stage: unpack_release(url, BINDGEN_SHA[version], stage),
                    lambda stage: valid_cli(stage / "wasm-bindgen.exe"))
            cli = cli_bin / "wasm-bindgen.exe"
        else:
            def cargo_install(stage):
                subprocess.run(["cargo", "install", "wasm-bindgen-cli", "--version", "=" + version,
                                "--locked", "--root", stage], cwd=ROOT, check=True)

            name = "wasm-bindgen.exe" if os.name == "nt" else "wasm-bindgen"
            install(cli_dir, cargo_install, lambda stage: valid_cli(stage / "bin" / name))
            cli = cli_bin / name
    if not clang or not ar:
        url = f"https://github.com/llvm/llvm-project/releases/download/llvmorg-{LLVM}/{LLVM_ARCHIVE}"
        install(llvm_dir, lambda stage: unpack_release(url, LLVM_SHA, stage),
                lambda stage: valid_clang(stage / "bin/clang.exe") and valid_ar(stage / "bin/llvm-ar.exe"))
        clang = clang or llvm_dir / "bin/clang.exe"
        ar = ar or llvm_dir / "bin/llvm-ar.exe"
    env = os.environ.copy()
    # Windows os.environ is case-insensitive, but its plain dict copy has uppercase keys.
    target_key = TARGET.upper() if os.name == "nt" else TARGET
    for prefix, tool in (("CC_", clang), ("AR_", ar)):
        env[prefix + target_key.replace("-", "_")] = str(tool)
        # cc checks the hyphenated target first when both keys are present.
        if prefix + target_key in env:
            env[prefix + target_key] = str(tool)
    return env, str(cli)

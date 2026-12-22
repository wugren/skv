"""Build the native skv-shim installer for the current runner."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
ASSETS = ROOT / "packaging"
DIST = ROOT / "dist"


def cargo_version():
    metadata = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=SRC
    )
    return next(p["version"] for p in json.loads(metadata)["packages"] if p["name"] == "skv-shim")


def build(target):
    subprocess.run(
        ["cargo", "build", "--locked", "--release", "-p", "skv-shim", "--target", target],
        cwd=SRC,
        check=True,
    )
    filename = "skv-shim.exe" if sys.platform == "win32" else "skv-shim"
    return SRC / "target" / target / "release" / filename


def check_version(binary, version):
    actual = subprocess.check_output([binary, "--version"], text=True).strip()
    if actual != f"skv-shim {version}":
        raise ValueError(f"unexpected binary version: {actual}")


def install_file(source, destination, mode):
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(mode)


def windows(stage, version):
    target = "x86_64-pc-windows-msvc"
    binary = build(target)
    check_version(binary, version)
    shutil.copyfile(binary, stage / binary.name)
    assets = ASSETS / "windows"
    subprocess.run(
        ["rustc", "--target", target, "-O", assets / "launcher.rs", "-o", stage / "skv-shim-launcher.exe"],
        check=True,
    )
    compiler = shutil.which("ISCC.exe")
    if not compiler:
        compiler = Path(os.environ["ProgramFiles(x86)"]) / "Inno Setup 6" / "ISCC.exe"
    subprocess.run(
        [
            compiler, f"/DShimVersion={version}", f"/DBinaryPath={stage}",
            f"/DOutputPath={stage}", assets / "install.iss",
        ],
        check=True,
    )
    return stage / f"skv-shim_{version}_amd64_Setup.exe"


def macos(stage, version):
    root = stage / "root"
    identifier = "com.buckyos.skv-shim"
    binary = root / "Library/Application Support" / identifier / "skv-shim"
    binary.parent.mkdir(parents=True)
    binary.parent.chmod(0o755)
    intel = build("x86_64-apple-darwin")
    silicon = build("aarch64-apple-darwin")
    subprocess.run(["lipo", "-create", intel, silicon, "-output", binary], check=True)
    binary.chmod(0o755)
    subprocess.run(["lipo", binary, "-verify_arch", "x86_64", "arm64"], check=True)
    check_version(binary, version)

    # /usr/local/bin may be user-writable. Only the CLI uses this link.
    cli = root / "usr/local/bin/skv-shim"
    cli.parent.mkdir(parents=True)
    installed = Path("/") / binary.relative_to(root)
    cli.symlink_to(installed)
    # macOS /etc is a symlink to /private/etc. path_helper reads one directory per line.
    paths = root / "private/etc/paths.d/skv-shim"
    paths.parent.mkdir(parents=True)
    paths.write_text(f"{installed.parent}\n", encoding="utf-8")
    paths.chmod(0o644)
    plist = ASSETS / "macos" / f"{identifier}.plist"
    subprocess.run(["plutil", "-lint", plist], check=True)
    agent = root / "Library/LaunchAgents" / plist.name
    install_file(plist, agent, 0o644)
    scripts = stage / "scripts"
    install_file(ASSETS / "macos/postinstall", scripts / "postinstall", 0o755)
    package = stage / f"skv-shim-{version}.pkg"
    subprocess.run(
        [
            "pkgbuild", "--root", root, "--identifier", identifier, "--version", version,
            "--install-location", "/", "--ownership", "recommended", "--scripts", scripts, package,
        ],
        check=True,
    )
    payload = subprocess.check_output(["pkgutil", "--payload-files", package], text=True)
    files = {Path(line.lstrip("/")) for line in payload.splitlines()}
    if not {path.relative_to(root) for path in (binary, cli, agent, paths)} <= files:
        raise ValueError("missing skv-shim, CLI link, LaunchAgent or PATH entry in package")
    return package


def ubuntu(stage, version):
    root = stage / "root"
    binary = build("x86_64-unknown-linux-musl")
    install_file(binary, root / "usr/bin/skv-shim", 0o755)
    install_file(ASSETS / "ubuntu/skv-shim.sh", root / "etc/profile.d/skv-shim.sh", 0o644)
    units = root / "usr/lib/systemd/user"
    service = ASSETS / "ubuntu/skv-shim.service"
    install_file(service, units / service.name, 0o644)
    wants = units / "default.target.wants"
    wants.mkdir()
    (wants / service.name).symlink_to(Path("..") / service.name)

    control = root / "DEBIAN/control"
    control.parent.mkdir()
    install_file(ASSETS / "ubuntu/postinst", control.parent / "postinst", 0o755)
    control.write_text(
        "Package: skv-shim\n"
        f"Version: {version}\n"
        "Architecture: amd64\n"
        "Maintainer: skv-shim contributors\n"
        "Description: Local OpenSSH agent forwarding signing requests to skv-server\n",
        encoding="utf-8",
    )
    package = stage / f"skv-shim_{version}_amd64.deb"
    subprocess.run(["dpkg-deb", "--root-owner-group", "--build", root, package], check=True)
    extracted = stage / "extracted"
    subprocess.run(["dpkg-deb", "--extract", package, extracted], check=True)
    check_version(extracted / "usr/bin/skv-shim", version)
    return package


def main() -> None:
    package = {"win32": windows, "darwin": macos, "linux": ubuntu}[sys.platform]
    version = cargo_version()
    DIST.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=DIST) as stage:
        installer = package(Path(stage), version)
        if not installer.stat().st_size:
            raise ValueError("empty installer")
        installer.replace(DIST / installer.name)


if __name__ == "__main__":
    main()

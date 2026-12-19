"""Task DV runner and a hard-power-cut check against a disposable ext4 guest."""
import gzip
import io
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[4]
TARGET = Path(os.environ.get("SKV_TEST_TARGET", "/tmp/ssh-agent-002-target"))
TOOLS = Path(os.environ.get("SKV_QEMU_TOOLS", "/tmp/ssh-agent-002-vm/root"))
FIXTURE = "key_management::storage::tests::t010_guest_fixture"


def command(*more):
    return [
        "cargo", "test", "--locked", "--release", "-p", "skv-server",
        "--manifest-path", str(ROOT / "src/Cargo.toml"), "--target-dir", str(TARGET), *more,
    ]


def test_executable():
    run = subprocess.run(command("--no-run", "--message-format=json"), check=True, text=True, stdout=subprocess.PIPE)
    for line in run.stdout.splitlines():
        message = json.loads(line)
        if (message.get("reason") == "compiler-artifact" and message.get("executable")
                and message["target"]["name"] == "skv-server" and message["profile"]["test"]):
            return Path(message["executable"])
    raise RuntimeError("skv-server test executable not found")


def check_lifecycle_compiler():
    # Use a disposable, otherwise identical crate consumer. Each probe can
    # fail only for its expected Rust diagnostic, not an arbitrary build error.
    with tempfile.TemporaryDirectory(prefix="skv-compile-boundary-") as work:
        shadow = Path(work)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / "src" / name, shadow / name)
        for member in ("skv-server", "skv-shim"):
            shutil.copytree(ROOT / "src" / member, shadow / member, ignore=shutil.ignore_patterns("target"))
        main_rs = shadow / "skv-server/src/main.rs"
        original = main_rs.read_text()
        probes = [
            ("E0451", "available", """
fn invalid_construct(path: &std::path::Path) {
    use key_management::{KeyStore, LoadMode, LocalSecret};
    let loaded = KeyStore::load_local_keys(path, LoadMode::OpenExisting, LocalSecret::new(vec![])).unwrap();
    let _ = KeyStore { available: true, ..loaded };
}
"""),
            ("E0382", "borrow of moved value", """
fn invalid_after_release(path: &std::path::Path) {
    use key_management::{KeyStore, LoadMode, LocalSecret};
    let loaded = KeyStore::load_local_keys(path, LoadMode::OpenExisting, LocalSecret::new(vec![])).unwrap();
    drop(loaded);
    let _ = loaded.list_keys();
}
"""),
        ]
        for code, diagnostic, probe in probes:
            main_rs.write_text(original + probe)
            result = subprocess.run([
                "cargo", "check", "--locked", "-p", "skv-server", "--manifest-path",
                str(shadow / "Cargo.toml"), "--target-dir", str(TARGET),
            ], capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"}, timeout=120)
            codes = set(re.findall(r"error\[(E\d+)\]", result.stderr))
            if result.returncode == 0 or codes != {code} or diagnostic not in result.stderr:
                raise RuntimeError(f"expected compiler lifecycle rejection {code}\n{result.stderr}")
            print(f"Compile boundary PASS: {code}", flush=True)


def archive(path, busybox, executable, action):
    init = (
        "#!/bin/busybox sh\n"
        "set -eu\n"
        "/bin/busybox mount -t proc proc /proc\n"
        "/bin/busybox mount -t devtmpfs devtmpfs /dev\n"
        "until [ -b /dev/vda ]; do /bin/busybox sleep 1; done\n"
        "/bin/busybox mount -t ext4 /dev/vda /disk\n"
        "/bin/busybox chmod 700 /disk\n"
        f"export SKV_POWER_ACTION={action}\n"
        f"exec /fixture --exact {FIXTURE} --ignored --nocapture\n"
    )
    directories = {"bin", "disk", "dev", "proc"}
    files = {"init": init.encode(), "bin/busybox": busybox.read_bytes(), "fixture": executable.read_bytes()}
    dependencies = subprocess.check_output(["ldd", str(executable)], text=True)
    for match in re.findall(r"(/[^\s]+)\s+\(", dependencies):
        library = Path(match)
        files[match.lstrip("/")] = library.read_bytes()
        directories.update(str(parent).lstrip("/") for parent in library.parents if str(parent) != "/")
    # Linux initramfs uses ASCII newc records, each header/name/payload padded to 4 bytes.
    result = io.BytesIO()

    def entry(ino, name, kind, body):
        encoded = name.encode() + b"\x00"
        fields = [ino, kind, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(encoded), 0]
        result.write(b"070701" + "".join(f"{value:08x}" for value in fields).encode())
        result.write(encoded)
        result.write(b"\x00" * (-result.tell() % 4))
        result.write(body)
        result.write(b"\x00" * (-result.tell() % 4))

    ino = 1
    for name in sorted(directories, key=lambda value: (value.count("/"), value)):
        entry(ino, name, stat.S_IFDIR | 0o755, b"")
        ino += 1
    for name, body in files.items():
        entry(ino, name, stat.S_IFREG | 0o755, body)
        ino += 1
    entry(ino, "TRAILER!!!", 0, b"")
    path.write_bytes(gzip.compress(result.getvalue(), compresslevel=3))


def power():
    vm = Path(os.environ.get("SKV_QEMU_BIN", TOOLS / "usr/bin/qemu-system-x86_64"))
    bios = Path(os.environ.get("SKV_QEMU_BIOS", TOOLS / "usr/share/seabios/bios-256k.bin"))
    busybox = Path(os.environ.get("SKV_QEMU_BUSYBOX", TOOLS / "usr/bin/busybox"))
    kernel = Path(os.environ.get("SKV_QEMU_KERNEL", "/mnt/c/Program Files/WSL/tools/kernel"))
    for path in (vm, bios, busybox, kernel):
        if not path.is_file():
            raise RuntimeError(f"missing power-cut tool: {path}")
    binary = test_executable()
    environment = os.environ.copy()
    extra_libs = [str(TOOLS / "usr/lib/x86_64-linux-gnu"), str(TOOLS / "lib/x86_64-linux-gnu")]
    if environment.get("LD_LIBRARY_PATH"):
        extra_libs.append(environment["LD_LIBRARY_PATH"])
    environment["LD_LIBRARY_PATH"] = ":".join(extra_libs)
    use_kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    machine = "q35,accel=kvm" if use_kvm else "q35,accel=tcg"
    cpu = "host" if use_kvm else "max"
    with tempfile.TemporaryDirectory(prefix="skv-power-") as work:
        directory = Path(work)

        def boot(disk, action, expected):
            initrd = directory / "initrd.cpio.gz"
            archive(initrd, busybox, binary, action)
            args = [
                str(vm), "-L", str(TOOLS / "usr/share/qemu"), "-bios", str(bios),
                "-machine", machine, "-cpu", cpu, "-m", "2304", "-smp", "2",
                "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
                "-no-reboot", "-kernel", str(kernel), "-initrd", str(initrd),
                "-append", "console=ttyS0 rdinit=/init nokaslr quiet panic=1",
                "-drive", f"file={disk},if=virtio,format=raw,cache=none", "-nic", "none",
            ]
            output = bytearray()
            with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=environment) as child:
                try:
                    with selectors.DefaultSelector() as events:
                        events.register(child.stdout, selectors.EVENT_READ)
                        deadline = time.monotonic() + 180
                        while time.monotonic() < deadline:
                            if not events.select(max(0, deadline - time.monotonic())):
                                break
                            part = os.read(child.stdout.fileno(), 4096)
                            if not part:
                                break
                            output.extend(part)
                            if expected.encode() in output:
                                return
                            if b"Kernel panic" in part or b"test result: FAILED" in part:
                                break
                finally:
                    if child.poll() is None:
                        # Stop the whole guest, not merely the Rust process. No
                        # shutdown, unmount or userspace sync takes place.
                        child.kill()
                    child.wait(timeout=20)
            raise RuntimeError(f"guest did not reach {expected}\n{output[-16000:].decode(errors='replace')}")

        for phase in ("before", "mid", "after"):
            disk = directory / f"{phase}.img"
            with disk.open("wb") as handle:
                handle.truncate(48 * 1024 * 1024)
            subprocess.run(["mkfs.ext4", "-q", "-F", disk], check=True)
            boot(disk, phase, f"SKV_CUT_READY {phase}")
            boot(disk, f"probe-{phase}", f"SKV_PROBE_PASS {phase}")
            print(f"QEMU/ext4 cold boot PASS: {phase}", flush=True)


def main():
    mode, = sys.argv[1:]
    if mode not in {"dv", "power"}:
        raise SystemExit("expected dv or power")
    if os.name == "nt":
        distribution = os.environ.get("SKV_TEST_WSL", "Ubuntu-24.04")
        prefix = ["wsl.exe", "-d", distribution, "--exec"]
        path = subprocess.check_output(prefix + ["wslpath", "-a", str(Path(__file__).resolve())], text=True).strip()
        subprocess.run(prefix + ["python3", path, mode], check=True)
    elif not sys.platform.startswith("linux"):
        raise SystemExit("DV requires a Linux ext4 environment")
    else:
        # wsl.exe --exec does not read profile scripts that add rustup to PATH.
        os.environ["PATH"] = f"{Path.home() / '.cargo/bin'}:{os.environ.get('PATH', '')}"
        if mode == "dv":
            check_lifecycle_compiler()
            subprocess.run(command("key_management::", "--", "--test-threads=2"), check=True)
        else:
            power()


if __name__ == "__main__":
    main()

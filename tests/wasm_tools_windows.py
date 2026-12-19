"""Run the real BAT in an isolated Windows console with a disposable install cache."""

import ctypes
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def console_session(port):
    import msvcrt
    from ctypes import wintypes as win

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    # A runner started in a new process group may pass down "ignore Ctrl+C".
    assert kernel.SetConsoleCtrlHandler(None, False)
    signal.signal(signal.SIGINT, lambda *_: None)

    class Key(ctypes.Structure):
        _fields_ = [("type", win.WORD), ("down", win.BOOL), ("count", win.WORD),
                    ("vk", win.WORD), ("scan", win.WORD), ("char", win.WCHAR), ("state", win.DWORD)]

    def screen():
        info = (ctypes.c_short * 11)()
        assert kernel.GetConsoleScreenBufferInfo(out_handle, info)
        length = info[0] * info[1]
        text = ctypes.create_unicode_buffer(length + 1)
        assert kernel.ReadConsoleOutputCharacterW(out_handle, text, length, 0, ctypes.byref(win.DWORD()))
        return text.value.rstrip()

    def type_answer(answer):
        for char in answer + "\r":
            for down in (1, 0):
                event = Key(1, down, 1, ord(char.upper()), 0, char, 0)
                assert kernel.WriteConsoleInputW(in_handle, ctypes.byref(event), 1, ctypes.byref(win.DWORD()))

    def wait_for(condition, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if condition():
                return
            if child.poll() is not None:
                break
            time.sleep(.2)
        raise AssertionError(f"BAT exited or timed out ({child.poll()})\n{screen()[-1500:]}")

    def listening():
        with socket.socket() as sock:
            sock.settimeout(.2)
            return sock.connect_ex(("127.0.0.1", port)) == 0

    reader = os.open("CONIN$", os.O_RDWR)
    writer = os.open("CONOUT$", os.O_RDWR)
    try:
        in_handle = win.HANDLE(msvcrt.get_osfhandle(reader))
        out_handle = win.HANDLE(msvcrt.get_osfhandle(writer))
        for attempt, answer in enumerate(["n", "y", None], 1):
            child = subprocess.Popen(["cmd.exe", "/d", "/c", "run-debug.bat", "-Config", "test.json"],
                                     stdin=reader, stdout=writer, stderr=writer)
            try:
                if answer:
                    wait_for(lambda: screen().count("[y/N]") >= attempt, 60)
                    assert "wasm-bindgen 0.2.130" in screen()
                    type_answer(answer)
                if answer == "n":
                    assert child.wait(timeout=15) != 0
                    assert not Path("cache/ssh-agent/tools").exists() and not listening()
                else:
                    wait_for(listening, 600)
                    assert screen().count("[y/N]") <= 2
                    assert kernel.GenerateConsoleCtrlEvent(0, 0)
                    try:
                        child.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        raise AssertionError(f"Ctrl+C timeout, listening={listening()}\n{screen()[-900:]}")
                    assert not listening()
            finally:
                if child.poll() is None:
                    subprocess.run(["taskkill", "/PID", str(child.pid), "/T", "/F"], check=False)
    finally:
        os.close(reader)
        os.close(writer)


def verify():
    with tempfile.TemporaryDirectory() as dirname:
        root = Path(dirname)
        shutil.copytree(ROOT / "src", root / "src",
                        ignore=shutil.ignore_patterns("target", "pkg", "wasm", "__pycache__"))
        (root / "scripts").mkdir()
        for name in ("scripts/package.py", "run-debug.ps1", "run-debug.bat"):
            shutil.copyfile(ROOT / name, root / name)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        config = {"account": {"username": "synthetic", "password": "only-for-build-checks"},
                  "port": port, "login_rate_limit": {"window_seconds": 60, "max_attempts": 10}}
        (root / "test.json").write_text(json.dumps(config), "utf8")
        env = dict(os.environ, LOCALAPPDATA=str(root / "cache"),
                   CARGO_TARGET_DIR=str(ROOT / ".harness/051-build"))
        env.pop("WASM_BINDGEN", None)
        # cargo install can put the CLI next to the rustup proxies. Retain real Rust tools.
        rust_bin = Path(subprocess.check_output(["rustup", "which", "rustc"], text=True).strip()).parent
        env["PATH"] = os.pathsep.join([str(Path(sys.executable).parent), str(rust_bin)] + [
            part for part in os.get_exec_path() if not (Path(part) / "wasm-bindgen.exe").exists()])
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = subprocess.SW_HIDE
        subprocess.run([sys.executable, __file__, str(port)], cwd=root, env=env, check=True,
                       creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=startup,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=800)
        print("BAT rejected, accepted, reused cache and exited on Ctrl+C", flush=True)
        embedded = root / "src/skv-server/console/wasm"
        for name in ("secure-channel.js", "tls.js", "tls_bg.wasm"):
            data = (root / "src/tls-wasm/pkg" / name).read_bytes()
            assert data and data == (embedded / name).read_bytes()
        subprocess.run(["cargo", "test", "--manifest-path", "src/Cargo.toml", "--locked",
                        "--workspace", "--all-targets", "--no-run"], cwd=root, env=env, check=True)
        result = subprocess.run([sys.executable, "scripts/package.py", "--assets-only"], cwd=root,
                                env=dict(env, WASM_BINDGEN=str(root / "absent.exe")), capture_output=True)
        assert result.returncode and b"Invalid WASM_BINDGEN" in result.stderr, result.stderr
        assert not list(embedded.iterdir())
        print("Verified embedded assets, compile closure and failed-build invalidation")


if __name__ == "__main__":
    try:
        if len(sys.argv) == 2:
            console_session(int(sys.argv[1]))
        else:
            verify()
    except subprocess.CalledProcessError as exc:
        if exc.output:
            print(exc.output.decode(errors="replace"))
        raise

"""Build a source-only staging tree and verify the assets inside the executable."""
from pathlib import Path
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ("secure-channel.js", "tls.js", "tls_bg.wasm")


def check_interrupted_copy(root, copies, env):
    # Exercise the real packaging entrypoint in a child. Fail the last copy
    # after it has written a partial file, with two new scripts already staged.
    for name in ASSETS:
        (copies / name).write_bytes(b"stale asset")
    driver = """
from pathlib import Path
import runpy, shutil, subprocess

copy, run = shutil.copyfile, subprocess.run

def copy_with_fault(src, dst, **kwargs):
    if Path(dst).name == "tls_bg.wasm":
        for name in ("secure-channel.js", "tls.js"):
            assert Path(dst).with_name(name).read_bytes() == Path(src).with_name(name).read_bytes()
        Path(dst).write_bytes(b"partial")
        Path("copy-interrupted").touch()
        raise OSError("simulated interrupted asset transfer")
    return copy(src, dst, **kwargs)

def watch_build(cmd, *args, **kwargs):
    if "skv-server" in cmd:
        Path("server-build-started").touch()
    return run(cmd, *args, **kwargs)

shutil.copyfile = copy_with_fault
subprocess.run = watch_build
runpy.run_path("scripts/package.py", run_name="__main__")
"""
    result = subprocess.run([sys.executable, "-c", driver, "--debug"], cwd=root,
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert (root / "copy-interrupted").exists(), result.stdout[-1000:]
    assert result.returncode != 0, "copy failure did not abort packaging"
    assert not (root / "server-build-started").exists()
    assert not any((copies / name).exists() for name in ASSETS)
    print("Interrupted third copy removed all staged files and blocked server build")


def check(root):
    src = root / "src"
    app = src / "skv-server"
    generated = src / "tls-wasm" / "pkg"
    copies = app / "console" / "wasm"
    for package in ("tls-server", "tls-wasm"):
        manifest = src / package / "Cargo.toml"
        assert "skv-server" not in manifest.read_text("utf-8")
        assert not (src / package / "target").exists()
    env = dict(os.environ, CARGO_TARGET_DIR=str(root / "build"))
    subprocess.run(["cargo", "build", "--locked", "-p", "tls-server"], cwd=src, env=env, check=True)
    package = [sys.executable, "scripts/package.py", "--debug"]
    subprocess.run(package, cwd=root, env=env, check=True)
    expected = {name: (generated / name).read_bytes() for name in ASSETS}
    for name in ASSETS:
        assert expected[name] and expected[name] == (copies / name).read_bytes()
    # A deliberately broken generator must invalidate all previously staged inputs.
    failed = subprocess.run(package, cwd=root, env=dict(env, WASM_BINDGEN=str(root / "absent-tool")),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert failed.returncode and not any((copies / f).exists() for f in ASSETS)
    check_interrupted_copy(root, copies, env)
    run = root / "isolated"
    run.mkdir()
    executable = "skv-server.exe" if os.name == "nt" else "skv-server"
    shutil.copy2(root / "build" / "debug" / executable, run / executable)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    config = {"account": {"username": "synthetic", "password": "only-for-channel-tests"},
              "port": port, "login_rate_limit": {"window_seconds": 60, "max_attempts": 10}}
    (run / "config.json").write_text(json.dumps(config), "utf8")
    child = subprocess.Popen([str(run / executable), "--config", str(run / "config.json")], cwd=run,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        url = f"http://127.0.0.1:{port}"
        http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for attempt in range(100):
            try:
                with http.open(url + "/", timeout=3) as response:
                    assert "wasm-unsafe-eval" in response.headers["Content-Security-Policy"]
                break
            except OSError:
                if child.poll() is not None or attempt == 99:
                    raise
                time.sleep(.1)
        for name in ASSETS:
            with http.open(url + "/console/wasm/" + name, timeout=5) as response:
                assert response.read() == expected[name]
                assert response.headers.get_content_type() == (
                    "application/wasm" if name.endswith(".wasm") else "text/javascript")
        print("Clean build, failed-build invalidation and embedded resources passed")
    finally:
        child.terminate()
        child.wait(timeout=10)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for item in ("src/Cargo.toml", "src/Cargo.lock", "scripts/package.py"):
            (root / item).parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / item, root / item)
        for crate in ("skv-server", "tls-server", "tls-wasm", "skv-shim"):
            shutil.copytree(ROOT / "src" / crate, root / "src" / crate,
                            ignore=shutil.ignore_patterns("pkg", "target", "wasm", "__pycache__"))
        check(root)

"""Exercise a built deb in a disposable, unprivileged systemd user manager.

Run on Ubuntu from the repository root with a local package on stdin:
sudo systemd-run --quiet --wait --pipe --collect -p DynamicUser=yes -p Delegate=yes \
    --working-directory="$PWD" python3 tests/test_ubuntu_install.py < package.deb
"""

import os
from pathlib import Path
import subprocess
import tempfile
import time


def verify_login(home):
    # dpkg-deb applies the archive's root permissions to the extraction directory.
    # Keep the private user runtime directory separate and mode 0700.
    root = home / "package"
    subprocess.run(["dpkg-deb", "--extract", "-", root], check=True)
    units = root / "usr/lib/systemd/user"
    unit = units / "skv-shim.service"
    assert unit.read_bytes() == Path("packaging/ubuntu/skv-shim.service").read_bytes()
    assert (units / "default.target.wants" / unit.name).resolve() == unit
    # Redirect only the executable. Keep the package's actual login dependency.
    unit.write_text(unit.read_text().replace("/usr/bin/skv-shim", str(root / "usr/bin/skv-shim")))
    env = dict(HOME=str(home), PATH="/usr/bin:/bin", XDG_RUNTIME_DIR=str(home),
               XDG_CONFIG_HOME=str(home / ".config"), SYSTEMD_UNIT_PATH=f"{units}:/usr/lib/systemd/user")
    manager = subprocess.Popen(["/usr/lib/systemd/systemd", "--user"], env=env)
    try:
        def wait_for(predicate):
            for _ in range(100):
                if manager.poll() is not None:
                    raise RuntimeError(f"user manager exited with {manager.returncode}")
                if predicate():
                    return
                time.sleep(0.1)
            raise TimeoutError("user service did not reach expected state")

        config = home / ".config/skv-shim/config.yaml"
        socket = home / "skv-shim/agent.sock"
        wait_for(config.parent.is_dir)
        # The package is already extracted. Exercise the actual installer against
        # this manager without downloading again or touching the host package DB.
        for name, body in (("curl", 'while [ "$1" != -o ]; do shift; done; : > "$2"'),
                           ("sudo", 'test "$1" = apt-get')):
            stub = home / name
            stub.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
            stub.chmod(0o700)
        env["PATH"] = f"{home}:/usr/bin:/bin"
        result = subprocess.run(["sh", "packaging/install.sh", "--version", "1.0.1"], env=env,
                                check=True, timeout=15, text=True, stdout=subprocess.PIPE)
        assert "User service active" in result.stdout, result.stdout
        assert not socket.exists()
        key = "skv_ak_" + "a" * 32 + "_" + "A" * 52
        config.write_text(f"server_url: 'https://skv.example.invalid'\nauth_key: '{key}'\n")
        wait_for(socket.is_socket)
        assert socket.stat().st_uid == os.getuid()
        print("User manager started the packaged service, waited for configuration and created the user socket.")
    finally:
        manager.terminate()
        manager.wait(timeout=10)


if __name__ == "__main__":
    if os.getuid() == 0:
        raise SystemExit("Run in an isolated, non-root service")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        verify_login(Path(directory))

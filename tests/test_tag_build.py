"""Run Unit on Linux with PyYAML, actionlint and pwsh. DV also needs both release
packages built by scripts/package.py and scripts/package_shim.py, and Docker.
"""

from contextlib import contextmanager
import gzip
import os
from pathlib import Path
import plistlib
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from unittest.mock import patch
import uuid

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import package_shim as package

WORKFLOW = ROOT / ".github/workflows/build.yml"
VERSION = tomllib.loads((ROOT / "src/Cargo.toml").read_text())["workspace"]["package"]["version"]
PLIST = "Library/LaunchAgents/com.buckyos.skv-shim.plist"
MAC_BINARY = "Library/Application Support/com.buckyos.skv-shim/skv-shim"
MAC_CLI = "usr/local/bin/skv-shim"
MAC_PATH = "private/etc/paths.d/skv-shim"
UNIT = "usr/lib/systemd/user/skv-shim.service"
WANTS = "usr/lib/systemd/user/default.target.wants/skv-shim.service"
PROFILE = "etc/profile.d/skv-shim.sh"
DEB_FILES = {"usr/bin/skv-shim", UNIT, WANTS, PROFILE}


def files(root):
    return {str(p.relative_to(root)) for p in root.rglob("*") if not p.is_dir()}


class Unit(unittest.TestCase):
    def setUp(self):
        self.workflow = yaml.safe_load(WORKFLOW.read_text())
        self.jobs = self.workflow["jobs"]
        self.matrix = self.jobs["shim"]["strategy"]["matrix"]["include"]
        self.iss = (package.ASSETS / "windows/install.iss").read_text()
        self.launcher = (package.ASSETS / "windows/launcher.rs").read_text()
        self.plist = plistlib.loads((package.ASSETS / "macos" / Path(PLIST).name).read_bytes())
        self.unit = (package.ASSETS / "ubuntu/skv-shim.service").read_text()
        stage = tempfile.TemporaryDirectory()
        self.addCleanup(stage.cleanup)
        self.stage = Path(stage.name)

    def test_events(self):
        subprocess.run(["actionlint", WORKFLOW], check=True)
        # The recursive glob matches both v1 and releases/v1. Only push tags are selected.
        self.assertEqual(self.workflow["on"], {"push": {"tags": ["**"]}})
        for job in self.jobs.values():
            self.assertEqual(job["if"], "github.event.deleted == false")
            checkout = job["steps"][0]
            self.assertTrue(checkout["uses"].startswith("actions/checkout@"))
            self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")

    def test_upload_guard(self):
        for name, job in self.jobs.items():
            self.assertFalse(job.get("continue-on-error"))
            *build, upload = job["steps"]
            self.assertTrue(upload["uses"].startswith("actions/upload-artifact@"))
            self.assertNotIn("if", upload)  # default success()
            self.assertEqual(upload["with"]["if-no-files-found"], "error")
            self.assertFalse(any(step.get("continue-on-error") for step in job["steps"]))
            if name == "server":
                self.assertEqual(build[-1]["shell"], "bash")  # errexit and pipefail
                commands = build[-1]["run"]
                for command in ["python3 scripts/package.py", "docker build", "docker save",
                                "docker load", 'docker run --rm "$image" --version']:
                    self.assertIn(command, commands)
                self.assertEqual(upload["with"]["path"], "skv-server-linux-amd64.tar.gz")
            else:
                self.assertTrue(any(s.get("run", "").endswith("scripts/package_shim.py") and
                                    "if" not in s for s in build))
                self.assertEqual(upload["with"]["path"], "${{ matrix.package }}")

    def test_windows(self):
        exe = self.stage / "skv-shim.exe"
        exe.touch()
        stage = self.stage / "stage"
        stage.mkdir()
        with patch.object(package, "build", return_value=exe) as build, \
             patch.object(package, "check_version") as check, \
             patch("shutil.which", return_value="ISCC.exe"), patch("subprocess.run") as run:
            installer = package.windows(stage, VERSION)
        build.assert_called_once_with("x86_64-pc-windows-msvc")
        check.assert_called_once_with(exe, VERSION)
        self.assertIn("/DShimVersion=" + VERSION, run.call_args.args[0])
        self.assertEqual(installer.name, f"skv-shim_{VERSION}_amd64_Setup.exe")
        self.assertTrue(any((ROOT / "dist" / installer.name).match(m["package"]) for m in self.matrix))
        for directive in ["ArchitecturesInstallIn64BitMode=x64compatible",
                          r"DefaultDirName={commonpf64}\skv-shim", "AppVersion={#ShimVersion}",
                          "OutputBaseFilename=skv-shim_{#ShimVersion}_amd64_Setup"]:
            self.assertIn(directive, self.iss)
        self.assertNotIn("Uninstallable=no", self.iss)

    def test_windows_path(self):
        self.assertIn("ChangesEnvironment=yes", self.iss)
        code = " ".join(self.iss.split())
        # The workflow's Inno Setup 6 compiler has no NativeInt or NativeUInt.
        # The two pointer arguments in this type-only registry query must be null.
        self.assertIn("function RegGetValue(Key: LongInt; SubKey, Name: String; Flags: Cardinal; "
                      "var ValueType: Cardinal; Data, Size: Cardinal): LongInt; "
                      "external 'RegGetValueW@advapi32.dll stdcall';", code)
        self.assertIn("RegGetValue(HKLM, SubKey, Name, $1001FFFF, Result, 0, 0);", code)
        for fragment in [
            "if not Installing then begin if RegistryType(OwnerKey, OwnerValue) = 0 then Exit;",
            """Entries := StringSplitEx(Value, [';'], '"', stAll);""",
            "Entry := RemoveBackslashUnlessRoot(RemoveQuotes(Trim(Entries[I])));",
            r"if (CompareText(Entry, App) = 0) or ((ValueType = RegExpandString) and "
            r"(CompareText(Entry, '%ProgramFiles%\skv-shim') = 0)) then Exit;",
            "if Value <> '' then Value := Value + ';';",
            "RegWriteDWordValue(HKLM, OwnerKey, OwnerValue, ValueType)",
            "WritePath(ValueType, Value + App)",
            "if CurUninstallStep = usUninstall then UpdatePath(False);",
            "else if Entries[I] = App then begin",
            "Delete(Value, Offset - 1, Length(App) + 1)",
            "Delete(Value, 1, Length(App) + 1)",
        ]:
            self.assertIn(fragment, code)

        subprocess.run(["actionlint", WORKFLOW], check=True)
        step = next(s for s in self.jobs["shim"]["steps"]
                    if s.get("name") == "Check Windows installation and removal")
        self.assertEqual(step["if"], "runner.os == 'Windows'")
        self.assertEqual(step["shell"], "pwsh")
        script = step["run"]
        # Parse only. The native test modifies HKLM on the disposable Windows runner.
        parser = """
            $errors = $null
            $null = [System.Management.Automation.Language.Parser]::ParseInput(
                [Console]::In.ReadToEnd(), [ref]$null, [ref]$errors)
            if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
        """
        subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", parser],
                       input=script, text=True, check=True)
        for fragment in [
            "DoNotExpandEnvironmentNames", "(Read-MachinePath) -cne $expected",
            "$key.GetValueKind('Path') -ne $kind", r"%SystemRoot%\skv-path-check;$app-tools",
            "Get-Command skv-shim -CommandType Application", "skv-shim --version",
            r'Assert-MachinePath "$before;%SystemRoot%\skv-later" ExpandString',
            r"%ProgramFiles%\SKV-SHIM", "Assert-MachinePath $before String",
            "$key.SetValue('Path', $original, $originalKind)",
        ]:
            self.assertIn(fragment, script)
        steps = [line.strip() for line in script.splitlines()]
        appended = 'Assert-MachinePath "$before;$app" ExpandString'
        preserved = "Assert-MachinePath $existing ExpandString"
        self.assertEqual(steps[steps.index("Install-Shim"):][:4],
                         ["Install-Shim", appended, "Install-Shim", appended])
        start = steps.index(preserved)
        self.assertEqual(steps[start-1:start+3], ["Install-Shim", preserved, "Uninstall-Shim", preserved])

    def test_windows_path_failures(self):
        code = " ".join(self.iss.split())
        self.assertRegex(code, r"if Status = 2 then .*?Result := 0 else if "
                               r"\(Status <> 0\) or \(Result = 0\) then RaiseException")
        read = ("if ValueType <> 0 then if not RegQueryStringValue(HKLM, EnvironmentKey, "
                "'Path', Value) then RaiseException")
        self.assertLess(code.index(read), code.index("if not WritePath("))
        for write in ["RegWriteStringValue", "RegWriteExpandStringValue"]:
            self.assertIn(f"Result := {write}(HKLM, EnvironmentKey, 'Path', Value)", code)
        self.assertIn("if not RegWriteDWordValue(HKLM, OwnerKey, OwnerValue, ValueType) "
                      "then RaiseException", code)
        self.assertIn("if not WritePath(ValueType, Value + App) then begin "
                      "if not RegDeleteValue(HKLM, OwnerKey, OwnerValue) then RaiseException", code)
        self.assertIn("RaiseException('Cannot add skv-shim to machine PATH.');", code)
        self.assertIn("if not WritePath(ValueType, Value) then RaiseException", code)
        self.assertIn("PathUpdateFailed := True; UpdatePath(True); PathUpdateFailed := False;", code)
        self.assertIn("if PathUpdateFailed then Result := 1;", code)

    def test_macos(self):
        root = self.stage / "root"
        binary = root / MAC_BINARY
        payload = {MAC_BINARY, MAC_CLI, PLIST, MAC_PATH}
        intel, arm = "x86_64-apple-darwin", "aarch64-apple-darwin"

        def tool(argv, check):
            if argv[:2] == ["lipo", "-create"]:
                self.assertEqual(argv[2:], [intel, arm, "-output", binary])
                binary.touch()

        with patch.object(package, "build", side_effect=lambda target: target), \
             patch.object(package, "check_version") as check, \
             patch("subprocess.run", side_effect=tool) as run, \
             patch("subprocess.check_output", return_value="\n".join(f"./{p}" for p in payload)):
            installer = package.macos(self.stage, VERSION)
        check.assert_called_once_with(binary, VERSION)
        run.assert_any_call(["lipo", binary, "-verify_arch", "x86_64", "arm64"], check=True)
        run.assert_any_call(["pkgbuild", "--root", root, "--identifier", self.plist["Label"],
                             "--version", VERSION, "--install-location", "/", "--ownership",
                             "recommended", installer], check=True)
        self.assertEqual(files(root), payload)
        self.assertEqual((root / MAC_CLI).readlink(), Path("/") / MAC_BINARY)
        self.assertEqual((root / MAC_PATH).read_text(), f"/{Path(MAC_BINARY).parent}\n")
        self.assertEqual(self.plist["ProgramArguments"], ["/" + MAC_BINARY])
        self.assertIn("sudo rm /etc/paths.d/skv-shim\n", (ROOT / "docs/modules/ssh-agent.md").read_text())
        for path, mode in [(binary.parent, 0o755), (binary, 0o755), (root / PLIST, 0o644),
                           (root / MAC_PATH, 0o644)]:
            self.assertFalse(path.is_symlink())
            self.assertEqual(path.stat().st_mode & 0o7777, mode)
        self.assertEqual(plistlib.loads((root / PLIST).read_bytes()), self.plist)
        self.assertEqual(installer.name, f"skv-shim-{VERSION}.pkg")
        self.assertTrue(any((ROOT / "dist" / installer.name).match(m["package"]) for m in self.matrix))

    def test_payload(self):
        self.assertEqual(re.findall(r"^\[(.+)\]$", self.iss, re.M), ["Setup", "Files", "Registry", "Code"])
        self.assertEqual(re.findall(r'^Source: "\{#BinaryPath\}\\([^"]+)"; DestDir: "\{app\}"',
                                    self.iss, re.M), ["skv-shim.exe", "skv-shim-launcher.exe"])
        self.assertEqual(self.iss.count("Source:"), 2)
        self.assertEqual(self.iss.count("Root:"), 1)
        self.assertNotRegex(self.iss + self.launcher + self.unit + str(self.plist),
                            r"(?i)config\.yaml|\.ssh|auth_key|\.pem|\.der\b|SSH_AUTH_SOCK")
        binary = self.stage / "skv-shim"
        binary.touch()
        with patch.object(package, "build", return_value=binary), \
             patch.object(package, "check_version"), patch("subprocess.run"):
            package.ubuntu(self.stage, VERSION)
        self.assertEqual(files(self.stage / "root"), DEB_FILES | {"DEBIAN/control"})

    def test_login(self):
        self.assertIn(r'Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"', self.iss)
        self.assertIn(r'ValueData: """{app}\skv-shim-launcher.exe"""', self.iss)
        self.assertIn('windows_subsystem = "windows"', self.launcher)
        self.assertIn('current_exe()?.with_file_name("skv-shim.exe")', self.launcher)
        self.assertIn(".creation_flags(CREATE_NO_WINDOW)", self.launcher)
        self.assertNotIn(".arg", self.launcher)
        self.assertNotIn("Program", self.plist)
        self.assertEqual(self.plist["ProgramArguments"], ["/" + MAC_BINARY])
        self.assertTrue(self.plist["RunAtLoad"])
        self.assertNotIn("UserName", self.plist)
        self.assertIn("ExecStart=/usr/bin/skv-shim\n", self.unit)
        self.assertNotIn("User=", self.unit)
        self.assertIn("WantedBy=default.target", self.unit)

    def test_registration_lifecycle(self):
        self.assertIn("AppId=skv-shim\n", self.iss)
        self.assertIn('ValueName: "skv-shim"', self.iss)
        self.assertIn("Flags: uninsdeletevalue", self.iss)
        self.assertEqual(self.plist["Label"], Path(PLIST).stem)
        docs = (ROOT / "docs/modules/ssh-agent.md").read_text()
        for step in ["启动应用", "已安装的应用", "launchctl disable", "launchctl enable",
                     "launchctl bootout", f'app="/{Path(MAC_BINARY).parent}"',
                     f'if [ "$(readlink /{MAC_CLI})" = "$app/skv-shim" ]; then\n  sudo rm /{MAC_CLI}\nfi',
                     f'sudo rm /{PLIST} "$app/skv-shim"', 'sudo rmdir "$app"',
                     "pkgutil --forget com.buckyos.skv-shim", "mask --now skv-shim.service",
                     "unmask skv-shim.service", "apt remove skv-shim"]:
            self.assertIn(step, docs)


class ServerDV(unittest.TestCase):
    def test_image(self):
        image = f"skv-server:verify-{uuid.uuid4().hex}"
        archive = ROOT / "skv-server-linux-amd64.tar.gz"
        self.assertEqual((ROOT / ".dockerignore").read_text().splitlines(),
                         ["**", "!src/target/release/skv-server"])
        subprocess.run(["docker", "build", "--platform", "linux/amd64", "-t", image, ROOT], check=True)
        self.addCleanup(subprocess.run, ["docker", "image", "rm", image])
        with gzip.open(archive, "wb", compresslevel=1) as stream:
            stream.write(subprocess.check_output(["docker", "save", image]))
        subprocess.run(["docker", "image", "rm", image], check=True)
        subprocess.run(["docker", "load", "--input", archive], check=True)
        run = ["docker", "run", "--rm", "--network=none"]
        version = subprocess.check_output([*run, image, "--version"], text=True)
        self.assertEqual(version.strip(), f"skv-server {VERSION}")
        binary = subprocess.check_output([*run, "--entrypoint", "cat", image, "/usr/local/bin/skv-server"])
        for asset in ["secure-channel.js", "tls.js", "tls_bg.wasm"]:
            data = (ROOT / "src/tls-wasm/pkg" / asset).read_bytes()
            self.assertTrue(data and data in binary, asset)


class ShimDV(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.home = Path(home.name)
        self.env = {"HOME": home.name, "XDG_RUNTIME_DIR": home.name}
        self.endpoint = self.home / "agent.sock"
        self.config = self.home / ".config/skv-shim/config.yaml"
        self.config.parent.mkdir(parents=True)
        self.deb = package.DIST / f"skv-shim_{VERSION}_amd64.deb"
        self.root = self.home / "installed"
        self.shim = self.root / "usr/bin/skv-shim"
        subprocess.run(["dpkg-deb", "-x", self.deb, self.root], check=True)

    def test_deb(self):
        for field, expected in [("Architecture", "amd64"), ("Version", VERSION)]:
            self.assertEqual(subprocess.check_output(["dpkg-deb", "-f", self.deb, field],
                                                     text=True).strip(), expected)
        self.assertEqual(files(self.root), DEB_FILES)
        self.assertEqual((self.root / WANTS).resolve(strict=True), self.root / UNIT)
        self.assertEqual(self.shim.stat().st_mode & 0o777, 0o755)
        self.assertEqual(subprocess.check_output([self.shim, "--version"], text=True).strip(),
                         f"skv-shim {VERSION}")
        # dpkg removes ordinary payload files on remove, but retains conffiles.
        control = self.home / "control"
        subprocess.run(["dpkg-deb", "--control", self.deb, control], check=True)
        self.assertEqual(files(control), {"control"})
        profile = self.root / PROFILE
        self.assertFalse(profile.is_symlink())
        self.assertEqual(profile.stat().st_mode & 0o7777, 0o644)
        for before, expected in [
            ("", "/usr/bin"),
            ("/opt/my tools:/usr/bin-extra", "/opt/my tools:/usr/bin-extra:/usr/bin"),
            ("/opt/a:/usr/bin:/opt/b", "/opt/a:/usr/bin:/opt/b"),
            ("/usr/bin/:/opt/bin", "/usr/bin/:/opt/bin"),
        ]:
            with self.subTest(before=before):
                output = subprocess.check_output(
                    ["/bin/sh", "-ec", 'for i in 1 2; do . "$1"; printf "%s\\n" "$PATH"; done',
                     "login", profile], env={"PATH": before}, text=True)
                self.assertEqual(output.splitlines(), [expected, expected])

    def configure(self, token):
        self.config.write_text(f"server_url: http://127.0.0.1:1\nauth_key: {token}\nsocket_path: {self.endpoint}\n")
        self.config.chmod(0o600)

    @contextmanager
    def listening(self, stop):
        self.configure("skv_ak_" + "0" * 32 + "_" + "A" * 52)
        with subprocess.Popen([self.shim], env=self.env, stderr=subprocess.PIPE, text=True) as shim:
            try:
                deadline = time.monotonic() + 5
                while not self.endpoint.is_socket():
                    if shim.poll() is not None or time.monotonic() >= deadline:
                        self.fail("shim failed to start")
                    time.sleep(0.01)
                yield
                shim.send_signal(stop)
                self.assertEqual(shim.wait(timeout=5), 0)
            finally:
                if shim.poll() is None:
                    shim.kill()

    def test_rejections(self):
        def rejected():
            result = subprocess.run([self.shim], env=self.env, capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("listening on", result.stderr)
            self.assertNotIn("synthetic-secret", result.stdout + result.stderr)

        rejected()
        self.assertFalse(any(self.home.rglob("*.sock")))
        self.configure("synthetic-secret")
        rejected()
        self.assertFalse(self.endpoint.exists())
        with self.listening(signal.SIGTERM):
            before = self.endpoint.stat()
            rejected()
            self.assertEqual(self.endpoint.stat().st_ino, before.st_ino)
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(2)
                client.connect(str(self.endpoint))
        self.assertIn("Restart=no", (self.root / UNIT).read_text())
        self.assertFalse(plistlib.loads((package.ASSETS / "macos" / Path(PLIST).name).read_bytes())["KeepAlive"])
        launcher = (package.ASSETS / "windows/launcher.rs").read_text()
        self.assertEqual(launcher.count(".spawn()"), 1)
        self.assertNotRegex(launcher, r"\b(loop|while|for)\b")

    def test_logout(self):
        for stop in [signal.SIGTERM, signal.SIGINT]:
            with self.listening(stop):
                self.assertTrue(self.endpoint.is_socket())
            self.assertFalse(self.endpoint.exists())
        with self.listening(signal.SIGTERM):
            self.endpoint.unlink()
            self.endpoint.write_text("replacement")
        self.assertEqual(self.endpoint.read_text(), "replacement")


if __name__ == "__main__":
    unittest.main()

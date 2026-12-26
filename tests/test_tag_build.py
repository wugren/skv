"""Run Unit, Release and ImageContract on Linux with PyYAML, actionlint and pwsh.
ServerDV uses the Actions archive, Docker and the corresponding embedded assets.
ShimDV needs the Ubuntu package.
"""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from unittest.mock import patch
import zipfile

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
        self.assertEqual(set(self.jobs), {"validate", "server", "shim", "publish", "release"})
        self.assertEqual(self.jobs["validate"]["steps"][1]["shell"], "bash")
        self.assertNotIn("needs", self.jobs["validate"])
        for name in ["validate", "server", "shim"]:
            job = self.jobs[name]
            self.assertEqual(job["if"], "github.event.deleted == false")
            checkout = job["steps"][0]
            self.assertTrue(checkout["uses"].startswith("actions/checkout@"))
            self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")
        for name in ["server", "shim"]:
            self.assertEqual(self.jobs[name]["needs"], "validate")

    def test_upload_guard(self):
        for name, job in self.jobs.items():
            self.assertFalse(job.get("continue-on-error"))
            self.assertFalse(any(step.get("continue-on-error") for step in job["steps"]))
            if name in {"validate", "publish", "release"}:
                continue
            *build, upload = job["steps"]
            self.assertTrue(upload["uses"].startswith("actions/upload-artifact@"))
            self.assertNotIn("if", upload)  # default success()
            self.assertEqual(upload["with"]["if-no-files-found"], "error")
            if name == "server":
                self.assertEqual(build[-1]["shell"], "bash")  # errexit and pipefail
                commands = build[-1]["run"]
                node, = [s for s in build if s.get("uses", "").startswith("actions/setup-node@")]
                self.assertEqual(node["with"]["node-version"], "24")
                self.assertNotIn("if", node)
                for command in ["python3 scripts/package.py --buckyos-web", "docker build", "docker save",
                                "docker load", 'docker run --rm "$image" --version']:
                    self.assertIn(command, commands)
                self.assertEqual(commands.count("docker build"), 1)
                self.assertLess(commands.index("--buckyos-web"), commands.index("docker build"))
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
                             "recommended", "--scripts", self.stage / "scripts", installer], check=True)
        self.assertEqual((self.stage / "scripts/postinstall").stat().st_mode & 0o777, 0o755)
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
        self.assertEqual(files(self.stage / "root"), DEB_FILES | {"DEBIAN/control", "DEBIAN/postinst"})

    def test_login(self):
        self.assertIn("ExecAsOriginalUser(", self.iss)
        self.assertIn("StartupApproved", self.iss)
        self.assertIn("IsUserAnAdmin()", self.launcher)
        mac = (package.ASSETS / "macos/postinstall").read_text()
        self.assertIn("/dev/console", mac)
        self.assertIn('bootstrap "gui/$uid"', mac)
        ubuntu = (package.ASSETS / "ubuntu/postinst").read_text()
        self.assertIn('/run/user/$uid/bus', ubuntu)
        self.assertIn("manager is-enabled --quiet skv-shim.service", ubuntu)
        self.assertIn("manager start --no-block skv-shim.service", ubuntu)
        self.assertNotRegex(mac + ubuntu, r"auth_key|config\.yaml|connection\.yaml|enable-linger")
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
                     "launchctl bootout", f'app="/{Path(MAC_BINARY).parent.as_posix()}"',
                     f'if [ "$(readlink /{MAC_CLI})" = "$app/skv-shim" ]; then\n  sudo rm /{MAC_CLI}\nfi',
                     f'sudo rm /{PLIST} "$app/skv-shim"', 'sudo rmdir "$app"',
                     "pkgutil --forget com.buckyos.skv-shim", "mask --now skv-shim.service",
                     "unmask skv-shim.service", "apt remove skv-shim"]:
            self.assertIn(step, docs)


class TagVersionCheck(unittest.TestCase):
    def setUp(self):
        self.workflow = yaml.safe_load(WORKFLOW.read_text())
        self.validate = self.workflow["jobs"]["validate"]
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.stage = Path(temp.name)

    def check(self, tag, version=None):
        cargo = self.stage / "src/Cargo.toml"
        cargo.parent.mkdir(exist_ok=True)
        manifest = (ROOT / "src/Cargo.toml").read_text(encoding="utf-8")
        if version is not None:
            manifest, count = re.subn(r'(?m)^(version = ")[^"]+(")',
                                      rf"\g<1>{version}\g<2>", manifest, count=1)
            self.assertEqual(count, 1)
        cargo.write_text(manifest, encoding="utf-8")
        step = self.validate["steps"][1]
        self.assertEqual(step["shell"], "bash")
        return subprocess.run([shutil.which("bash") or "/bin/bash", "-eo", "pipefail", "-c", step["run"]],
                              cwd=self.stage, env={**os.environ, "GITHUB_REF_NAME": tag},
                              text=True, capture_output=True)

    def test_matching_tag_passes(self):
        result = self.check(f"v{VERSION}")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_mismatched_and_non_version_tags_fail(self):
        expected = f"v{VERSION}"
        tags = [f"v{VERSION}-rc1", f"releases/{expected}", f"V{VERSION}", VERSION,
                f"{expected} ", "daily", "v01.0.0"]
        if VERSION != "9.9.9":
            tags.append("v9.9.9")
        for tag in tags:
            with self.subTest(tag=tag):
                result = self.check(tag)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(tag, result.stderr)
                self.assertIn(expected, result.stderr)

    def test_workspace_version_comes_from_cargo_manifest(self):
        other = "0.9.9" if VERSION != "0.9.9" else "0.8.8"
        result = self.check(f"v{other}", version=other)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.check(f"v{VERSION}", version=other)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"v{VERSION}", result.stderr)
        self.assertIn(f"v{other}", result.stderr)


class Release(unittest.TestCase):
    registry = "ghcr.io/wugren/skv-server"
    sha = "ab" * 20
    archive = "skv-server-linux-amd64.tar.gz"

    def setUp(self):
        self.workflow = yaml.safe_load(WORKFLOW.read_text())
        self.server = self.workflow["jobs"]["server"]
        self.publish = self.workflow["jobs"]["publish"]
        self.release = self.workflow["jobs"]["release"]
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.stage = Path(temp.name)
        self.log = self.stage / "commands"
        # No real Docker, npm, network tools or inherited credentials in the child PATH.
        self.env = dict(PATH=str(self.stage), LOG=str(self.log), GITHUB_SHA=self.sha,
                        GITHUB_ACTOR="fixture", GITHUB_OUTPUT=str(self.stage / "outputs"))
        self.stub("docker", r"""
echo "$*" >> "$LOG"
if [[ $1 == login ]]; then
    [[ $(</dev/stdin) == fixture-token ]] || exit 1
fi
if [[ $1 == "$FAIL" ]]; then exit 23; fi
if [[ $1 == pull && $FAIL == image ]]; then exit 23; fi
if [[ $1 == pull ]]; then
    echo "Digest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
fi
if [[ $1 == image ]]; then
    echo '[{"Os":"linux","Architecture":"amd64","Id":"fixture-id","RepoDigests":["ghcr.io/wugren/skv-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}]'
fi
""")
        self.stub("python3", '[[ $* == "scripts/package.py --buckyos-web" ]]')
        self.stub("gh", r"""
echo "$*" >> "$LOG"
[[ ${GH_TOKEN:-} == fixture-token ]] || exit 1
[[ ${GH_REPO:-} == wugren/skv ]] || exit 1
if [[ $1 == release && $2 == view ]]; then
    if [[ ${RELEASE_EXISTS:-0} == 1 ]]; then echo release; exit 0; fi
    exit 1
fi
if [[ -n ${GH_FAIL:-} && "$1 $2" == "$GH_FAIL" ]]; then exit 23; fi
""")
        (self.stage / "gzip").symlink_to("/usr/bin/gzip")

    def stub(self, name, body):
        path = self.stage / name
        path.write_text("#!/bin/bash -e\n" + body)
        path.chmod(0o700)

    def shell(self, step, **env):
        self.assertEqual(step["shell"], "bash")
        self.assertNotIn("if", step)
        return subprocess.run(["/bin/bash", "-eo", "pipefail", "-c", step["run"]],
                              cwd=self.stage, env={**self.env, **env}, check=True)

    def select(self, tag):
        output = Path(self.env["GITHUB_OUTPUT"])
        output.write_text("")
        selector, = [s for s in self.server["steps"] if s.get("id") == "release"]
        self.shell(selector, GITHUB_REF_NAME=tag)
        return output.read_text().splitlines()

    def push(self, version, fail=""):
        _, tag, push = self.publish["steps"]
        image = self.publish["env"]["IMAGE"].replace("${{ needs.server.outputs.version }}", version)
        latest = self.publish["env"]["LATEST"]
        self.shell(tag, IMAGE=image, LATEST=latest)
        self.shell(push, IMAGE=image, LATEST=latest, GHCR_TOKEN="fixture-token", FAIL=fail)

    def test_version_image(self):
        self.assertEqual(self.server["outputs"], {
            "version": "${{ steps.release.outputs.version }}",
            "archive_id": "${{ steps.archive.outputs.artifact-id }}",
        })
        self.assertEqual(self.server["steps"][-1]["id"], "archive")
        download = self.publish["steps"][0]
        self.assertRegex(download["uses"], r"^actions/download-artifact@[0-9a-f]{40}$")
        self.assertEqual(download["with"], {
            "artifact-ids": "${{ needs.server.outputs.archive_id }}", "merge-multiple": True,
        })
        source = f"skv-server:{self.sha}"
        for version in ["0.1.0", "12.0.34"]:
            with self.subTest(version=version):
                self.log.write_text("")
                self.assertEqual(self.select("v" + version), [f"version={version}"])
                self.shell(self.server["steps"][-2])
                self.assertTrue((self.stage / self.archive).is_file())
                self.push(version)
                target = f"{self.registry}:{version}"
                self.assertEqual(self.log.read_text().splitlines(), [
                    f"build --platform linux/amd64 --tag {source} .", f"save {source}",
                    f"load --input {self.archive}", f"run --rm {source} --version",
                    f"load --input {self.archive}", f"tag {source} {target}",
                    f"tag {source} {self.registry}:latest",
                    "login ghcr.io --username fixture --password-stdin", f"push {target}",
                    f"push {self.registry}:latest",
                ])
        app = json.loads((ROOT / "dapp_meta/app.json").read_text())
        meta = json.loads((ROOT / "dapp_meta/pikg.json").read_text())
        self.assertEqual(app["version"], "1.0.1")
        self.assertEqual(meta["sub_pkgs"]["amd64_docker_image"]["source"],
                         {"type": "docker-image", "image": f"{self.registry}:latest"})

    def test_release_boundary(self):
        self.assertEqual(set(self.workflow["jobs"]),
                         {"validate", "server", "publish", "shim", "release"})
        for tag in ["daily", "releases/v1.2.3", "1.2.3", "v1.2", "v1.2.3-rc1",
                    "v01.2.3", "v1.02.3", "v1.2.03", "v1x2x3", "v1.2.3+build"]:
            with self.subTest(tag=tag):
                self.assertEqual(self.select(tag), [])
        # Actions implicitly requires success() for this needs dependency.
        self.assertEqual(self.workflow["jobs"]["server"]["needs"], "validate")
        self.assertEqual(self.workflow["jobs"]["shim"]["needs"], "validate")
        self.assertEqual(self.publish["needs"], "server")
        self.assertEqual(self.publish["if"], "github.repository == 'wugren/skv' && "
                         "needs.server.outputs.version != '' && needs.server.outputs.archive_id != ''")
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        for name in ["validate", "server", "shim"]:
            self.assertNotIn("permissions", self.workflow["jobs"][name])
        self.assertEqual(self.publish["permissions"], {"packages": "write"})
        self.assertEqual(self.release["permissions"], {"contents": "write"})
        self.assertEqual(self.release["needs"], ["server", "publish", "shim"])
        self.assertEqual(self.release["if"], "github.repository == 'wugren/skv' && "
                         "needs.server.outputs.version != ''")
        self.assertNotIn("env", self.release)
        self.assertNotIn("continue-on-error", self.release)
        self.assertFalse(any(step.get("continue-on-error") for step in self.release["steps"]))
        download, publish_step = self.release["steps"]
        self.assertRegex(download["uses"], r"^actions/download-artifact@[0-9a-f]{40}$")
        self.assertEqual(download["with"], {"pattern": "skv-shim-*", "path": "dist",
                                            "merge-multiple": True})
        self.assertEqual(publish_step["env"], {"GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
                                               "GH_REPO": "${{ github.repository }}",
                                               "VERSION": "${{ needs.server.outputs.version }}"})
        download, tag, push = self.publish["steps"]
        self.assertNotIn("if", download)
        self.assertNotIn("GHCR_TOKEN", self.publish["env"])
        self.assertNotIn("env", tag)
        self.assertEqual(push["env"], {"GHCR_TOKEN": "${{ secrets.GITHUB_TOKEN }}"})
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.shell(self.server["steps"][-2], FAIL="run")
        self.assertEqual(error.exception.returncode, 23)
        self.assertNotIn("push ", self.log.read_text())

    def pack(self, *owner, missing=False):
        # Exercise the CLI on a private copy with a valid fixture PIKG so the
        # normalized package can be read back and the effective publisher checked.
        shutil.copytree(ROOT / "dapp_meta", self.stage / "dapp_meta")
        scripts = self.stage / "scripts"
        scripts.mkdir()
        for name in ["package.py", "pikg_image.py", "package.json", "package-lock.json"]:
            shutil.copyfile(ROOT / "scripts" / name, scripts / name)
        helper = self.stage / "make_fixture.py"
        helper.write_text(
            "import json, sys\n"
            f"sys.path.insert(0, {str(ROOT / 'tests')!r})\n"
            "import test_pikg_image as fx\n"
            "app = json.loads(open(sys.argv[1], encoding='utf-8').read())\n"
            "layout, info = fx.make_oci_files()\n"
            "fx.write_pikg(sys.argv[2], fx.pack_tar_gz(layout), info['manifest_digest'], appdoc=app)\n",
            encoding="utf-8",
        )
        self.stub("npm", '[[ $1 == ci ]]\necho npm >> "$LOG"')
        node_script = (
            "[[ $3 == pikg ]]\n"
            "echo \"$3 $4\" >> \"$LOG\"\n"
            "case \"$4\" in\n"
            "    build) /bin/cp \"$5/app.json\" build-app.json\n"
            "           echo '{\"ok\":true,\"data\":{\"dist_dir\":\"dist\"}}' ;;\n"
            "    pack) " + shlex.quote(sys.executable) + " \"$PIKG_HELPER\" build-app.json app.pikg\n"
            "          echo '{\"ok\":true,\"data\":{\"validation\":\"passed\",\"pikg_path\":\"app.pikg\",\"pikg_digest\":\"fixture\"}}' ;;\n"
            "    info) echo '{\"ok\":true,\"data\":{\"valid\":true}}' ;;\n"
            "    *) exit 1 ;;\n"
            "esac\n"
        )
        self.stub("node", node_script)
        output = self.stage / "out.pikg"
        result = subprocess.run([sys.executable, scripts / "package.py", "--pikg", *owner,
                                 "--output", output], cwd=self.stage, capture_output=True, text=True,
                                env={**self.env, "PIKG_HELPER": str(helper),
                                     "FAIL": "image" if missing else ""})
        meta = json.loads((ROOT / "dapp_meta/pikg.json").read_text(encoding="utf-8"))
        image = meta["sub_pkgs"]["amd64_docker_image"]["source"]["image"]
        inspect = f"image inspect {image}"
        pull = f"pull --platform linux/amd64 {image}"
        if missing:
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists())
            self.assertEqual(self.log.read_text().splitlines(), [pull])
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.log.read_text().splitlines(),
                         [pull, inspect, "npm", "pikg build", "pikg pack", "pikg info", inspect])
        with zipfile.ZipFile(output) as archive:
            return json.loads(archive.read("APPDOC.json"))

    def check_owner(self, app, user):
        self.assertEqual(app["owner"], f"did:bns:{user}")
        self.assertEqual(app["author"], f"did:bns:{user}")
        self.assertEqual(app["name"], "skv")
        self.assertEqual(app["show_name"], "SSH Key Vault")
        self.assertEqual(app["did"], f"did:bns:skv.{user}")

    def test_default_owner(self):
        self.check_owner(json.loads((ROOT / "dapp_meta/app.json").read_text()), "wugren")
        self.check_owner(self.pack(), "wugren")
        project = json.loads((ROOT / "dapp_meta/pikg.json").read_text())
        self.assertEqual(project["pikg_file"], "skv-1.0.1.pikg")
        self.assertEqual(project["sub_pkgs"]["amd64_docker_image"]["source"]["image"],
                         f"{self.registry}:latest")

    def test_app_identity(self):
        shell = (ROOT / "src/skv-server/console/index.html").read_text()
        self.assertIn("<title>SKV · ", shell)
        self.assertEqual(shell.count("<b>SKV</b>"), 2)
        script = (ROOT / "src/skv-server/console/app.js").read_text()
        self.assertIn(" · SKV", script)
        self.assertIn("'skv.locale'", script)
        self.assertNotIn("ssh-agent", script + shell)
        docs = (ROOT / "docs/modules/ssh-agent.md").read_text()
        self.assertIn("did:bns:skv.wugren", docs)
        self.assertIn("--output skv-0.1.0.pikg", docs)
        self.assertIn("SSH Key Vault", docs)
        self.assertIn("skv.locale", docs)
        self.assertIn("独立部署按浏览器的语言偏好顺序匹配", docs)
        self.assertIn("BuckyOS 安装优先采用受信桌面提供的语言", docs)
        for fixture in ("buckyos_container.sh", "buckyos_service.mjs"):
            body = (ROOT / "tests" / fixture).read_text()
            self.assertIn("did:bns:skv.skvtest", body)
            self.assertIn("skv.skvtest.bns.did", body)
            self.assertNotIn("skv-agent.skvtest", body)
            self.assertNotIn("ssh-agent.skvtest", body)

    def test_owner_override(self):
        self.check_owner(self.pack("did:bns:skvtest"), "skvtest")
        for name in ["app.json", "pikg.json"]:
            self.assertEqual((self.stage / "dapp_meta" / name).read_bytes(),
                             (ROOT / "dapp_meta" / name).read_bytes())

    def installers(self, version="0.1.0"):
        dist = self.stage / "dist"
        dist.mkdir(exist_ok=True)
        names = [f"skv-shim_{version}_amd64_Setup.exe", f"skv-shim-{version}.pkg",
                 f"skv-shim_{version}_amd64.deb"]
        for name in names:
            (dist / name).touch()
        return [f"dist/{name}" for name in names]

    def publish_release(self, version="0.1.0", *, exists=False, fail="", repo="wugren/skv",
                        check=True):
        _, publish_step = self.release["steps"]
        self.assertEqual(publish_step["shell"], "bash")
        self.assertNotIn("if", publish_step)
        result = subprocess.run(
            ["/bin/bash", "-eo", "pipefail", "-c", publish_step["run"]],
            cwd=self.stage,
            env={**self.env, "VERSION": version, "GH_TOKEN": "fixture-token", "GH_REPO": repo,
                 "RELEASE_EXISTS": "1" if exists else "0", "GH_FAIL": fail},
            text=True, capture_output=True,
        )
        if check:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def test_client_release(self):
        assets = self.installers()
        for exists in [False, True]:
            with self.subTest(exists=exists):
                self.log.write_text("")
                self.publish_release("0.1.0", exists=exists)
                expected = ["release view v0.1.0"]
                if not exists:
                    expected.append("release create v0.1.0 --title v0.1.0 --notes "
                                    "Client installers for skv-server 0.1.0")
                expected.append("release upload v0.1.0 --clobber " + " ".join(assets))
                self.assertEqual(self.log.read_text().splitlines(), expected)

    def test_client_release_failures(self):
        assets = self.installers()
        for missing in [assets[0], assets[1], assets[2]]:
            with self.subTest(missing=missing):
                Path(self.stage / missing).unlink()
                self.log.write_text("")
                result = self.publish_release(check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.log.read_text(), "")
                Path(self.stage / missing).touch()
        duplicate = self.stage / "dist" / "skv-shim-0.1.0-second.pkg"
        duplicate.touch()
        try:
            self.log.write_text("")
            result = self.publish_release(check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.log.read_text(), "")
        finally:
            duplicate.unlink()
        self.log.write_text("")
        result = self.publish_release(repo="", fail="", exists=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        for fail, exists, commands in [
            ("release create", False, ["release view", "release create"]),
            ("release upload", True, ["release view", "release upload"]),
        ]:
            with self.subTest(fail=fail):
                self.log.write_text("")
                result = self.publish_release(exists=exists, fail=fail, check=False)
                self.assertEqual(result.returncode, 23)
                logged = self.log.read_text().splitlines()
                self.assertEqual([line.split()[0] + " " + line.split()[1] for line in logged],
                                 commands)

    def test_image_name_and_docs(self):
        meta = json.loads((ROOT / "dapp_meta/pikg.json").read_text())
        image = meta["sub_pkgs"]["amd64_docker_image"]["source"]["image"]
        self.assertEqual(image, f"{self.registry}:latest")
        self.assertEqual(meta["sub_pkgs"]["amd64_docker_image"]["source"],
                         {"type": "docker-image", "image": image})
        for relative in [".github/workflows/build.yml", "dapp_meta/pikg.json",
                         "docs/modules/ssh-agent.md", "tests/buckyos_container.sh"]:
            self.assertNotIn("ghcr.io/wugren/skv-agent", (ROOT / relative).read_text())
        docs = (ROOT / "docs/modules/ssh-agent.md").read_text()
        self.assertIn(f"image={self.registry}:0.1.0", docs)
        self.assertIn("ghcr.io/wugren/skv-server:latest", docs)
        self.assertIn(f"image={image}", (ROOT / "tests/buckyos_container.sh").read_text())
        for text in ["GitHub Release", "`release` 任务", "contents: write",
                     "三个安装包附件", "不创建 GitHub Release"]:
            self.assertIn(text, docs)

    def test_release_failures(self):
        for failure in ["login", "push"]:
            with self.subTest(failure=failure):
                self.log.write_text("")
                with self.assertRaises(subprocess.CalledProcessError) as error:
                    self.push("0.1.0", fail=failure)
                self.assertEqual(error.exception.returncode, 23)
                commands = [line.split()[0] for line in self.log.read_text().splitlines()]
                self.assertEqual(commands, ["load", "tag", "tag", "login"] + (["push"] if failure == "push" else []))
        self.log.write_text("")
        self.pack(missing=True)


class ImageContract(unittest.TestCase):
    def test_shared_image(self):
        self.assertEqual((ROOT / ".dockerignore").read_text().splitlines(),
                         ["**", "!src/target/release/skv-server"])
        docker = (ROOT / "Dockerfile").read_text().splitlines()
        self.assertEqual([line for line in docker if line.startswith(("FROM ", "COPY ", "ADD "))],
                         ["FROM ubuntu:24.04", "COPY src/target/release/skv-server /usr/local/bin/skv-server"])
        self.assertFalse(any("ca-certificates" in line for line in docker))
        self.assertIn("USER 10001:10001", docker)
        self.assertIn("ENV SKV_CONTAINER=1", docker)
        self.assertIn("EXPOSE 8080", docker)
        self.assertIn('ENTRYPOINT ["/usr/local/bin/skv-server"]', docker)
        self.assertFalse(any(line.startswith("CMD ") for line in docker))
        docs = (ROOT / "docs/modules/ssh-agent.md").read_text()
        meta = json.loads((ROOT / "dapp_meta/pikg.json").read_text())
        tag = meta["sub_pkgs"]["amd64_docker_image"]["source"]["image"]
        self.assertEqual(tag, "ghcr.io/wugren/skv-server:latest")
        self.assertIn('image=ghcr.io/wugren/skv-server:0.1.0\ndocker pull "$image"', docs)
        self.assertIn("ghcr.io/wugren/skv-server:latest", docs)
        self.assertNotIn("docker tag ", docs)
        self.assertIn(f'image={tag}\n', (ROOT / "tests/buckyos_container.sh").read_text())
        self.assertIn("python scripts/package.py --pikg --output skv-0.1.0.pikg", docs)
        self.assertIn('--pikg "$PUBLISHER_DID"', docs)
        self.assertIn("--config /var/lib/skv-server/config.yaml", docs)
        self.assertIn("127.0.0.1:8080:8080", docs)
        self.assertNotIn("docker build ", docs)
        self.assertNotIn("docker run --rm --network host", docs)


class ServerDV(unittest.TestCase):
    def test_image(self):
        archive = ROOT / "skv-server-linux-amd64.tar.gz"
        image = "skv-server:" + subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        loaded = subprocess.check_output(["docker", "load", "--input", archive], text=True)
        self.assertIn(image, loaded)
        run = ["docker", "run", "--rm", "--network=none"]
        version = subprocess.check_output([*run, image, "--version"], text=True)
        self.assertEqual(version.strip(), f"skv-server {VERSION}")
        binary = subprocess.check_output([*run, "--entrypoint", "cat", image, "/usr/local/bin/skv-server"])
        for asset in ["secure-channel.js", "tls.js", "tls_bg.wasm", "buckyos.js"]:
            data = (ROOT / "src/skv-server/console/wasm" / asset).read_bytes()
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
        self.assertEqual(files(control), {"control", "postinst"})
        self.assertEqual((control / "postinst").stat().st_mode & 0o777, 0o755)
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
        def rejected(*args):
            result = subprocess.run([self.shim, *args], env=self.env, capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("listening on", result.stderr)
            self.assertNotIn("synthetic-secret", result.stdout + result.stderr)

        rejected("--config", self.config)
        self.assertFalse(any(self.home.rglob("*.sock")))
        self.configure("synthetic-secret")
        rejected("--config", self.config)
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

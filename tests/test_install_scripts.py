"""Tests for the skv-shim command-line install scripts, docs and README."""

from pathlib import Path
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INSTALL_SH = ROOT / "packaging/install.sh"
INSTALL_PS1 = ROOT / "packaging/windows/install.ps1"
DOCS = ROOT / "docs/modules/ssh-agent.md"
README = ROOT / "README.md"
RELEASES = "https://github.com/wugren/skv/releases"
SOURCE = "https://raw.githubusercontent.com/wugren/skv/main/packaging"
INSTALL_SH_URL = f"{SOURCE}/install.sh"
INSTALL_PS1_URL = f"{SOURCE}/windows/install.ps1"
SH = shutil.which("sh")
POWERSHELL = shutil.which("powershell")


def write_executable(path: Path, body: str) -> None:
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8", newline="\n")
    path.chmod(0o755)


def ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


class ShellInstallTests(unittest.TestCase):
    def setUp(self):
        if not SH:
            self.skipTest("sh is not available")
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.counter = 0

    def make_stubs(self, *, os_name="Darwin", arch="arm64", latest_url=f"{RELEASES}/tag/v0.1.0",
                   latest_fail=False, download_fail=False, install_fail=False, missing=()):
        self.counter += 1
        bin_dir = self.root / f"bin{self.counter}"
        bin_dir.mkdir()
        write_executable(bin_dir / "uname", f"""case "$1" in
  -s) echo '{os_name}' ;;
  -m) echo '{arch}' ;;
  *) echo '{os_name}' ;;
esac
""")
        if "curl" not in missing:
            latest = "exit 22" if latest_fail else f"echo '{latest_url}'"
            download = "exit 22" if download_fail else (
                'if [ -n "$out" ] && [ "$out" != "/dev/null" ]; then '
                ': > "$out"; echo "download-file $out" >> "$log"; fi')
            write_executable(bin_dir / "curl", f"""log="$(dirname "$0")/calls.log"
echo "curl $*" >> "$log"
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out=$a; fi
  prev=$a
done
url=""
for a in "$@"; do url=$a; done
case "$url" in
  */releases/latest)
    {latest}
    ;;
  *)
    {download}
    ;;
esac
""")
        if os_name == "Linux":
            write_executable(bin_dir / "id", 'echo "${TEST_UID:-1000}"\n')
            write_executable(bin_dir / "systemctl", """echo "systemctl $*" >> "$(dirname "$0")/calls.log"
case "$3" in
  --property=Wants)
    if [ "$FAIL_STEP" = "missing" ]; then
      echo "other.service skv-shim.service.backup"
    else
      echo "one.service skv-shim.service other.service"
    fi
    ;;
  --property=LoadState)
    if [ "$FAIL_STEP" = "masked" ]; then echo masked; else echo loaded; fi
    ;;
  *) [ "$2" != "$FAIL_STEP" ] ;;
esac
""")
            write_executable(bin_dir / "loginctl", """echo "loginctl $*" >> "$(dirname "$0")/calls.log"
exit 1
""")
        if "sudo" not in missing:
            fail = "exit 100" if install_fail else "exit 0"
            write_executable(bin_dir / "sudo", f"""log="$(dirname "$0")/calls.log"
echo "sudo $*" >> "$log"
for a in "$@"; do
  if [ -f "$a" ]; then echo "sudo-file $a" >> "$log"; fi
done
{fail}
""")
        for tool in ("installer", "apt-get"):
            if tool in missing:
                continue
            write_executable(bin_dir / tool, f"""echo "unexpected-tool {tool} $*" >> "$(dirname "$0")/calls.log"
exit 0
""")
        return bin_dir

    def run_script(self, bin_dir, args=(), env_extra=None):
        env = dict(os.environ)
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env.update(env_extra or {})
        return subprocess.run([SH, str(INSTALL_SH), *args], cwd=ROOT, env=env,
                              text=True, capture_output=True)

    def calls(self, bin_dir):
        log = Path(bin_dir) / "calls.log"
        if not log.exists():
            return []
        return log.read_text(encoding="utf-8").splitlines()

    def path_exists(self, path):
        return subprocess.run([SH, "-c", 'test -e "$1"', "sh", path], env=os.environ).returncode == 0

    def test_macos_install_default_latest(self):
        for arch in ("arm64", "x86_64"):
            with self.subTest(arch=arch):
                bin_dir = self.make_stubs(arch=arch)
                result = self.run_script(bin_dir)
                self.assertEqual(result.returncode, 0, result.stderr)
                log = self.calls(bin_dir)
                latest = next(line for line in log
                              if "https://github.com/wugren/skv/releases/latest" in line
                              and line.startswith("curl "))
                self.assertIn("--proto =https", latest)
                self.assertIn("--proto-redir =https", latest)
                package = next(line.split(" ", 1)[1] for line in log if line.startswith("download-file "))
                self.assertTrue(package.endswith("/skv-shim-0.1.0.pkg"), package)
                download = next(line for line in log if line.startswith("curl ")
                                and line.endswith(f"{RELEASES}/download/v0.1.0/skv-shim-0.1.0.pkg"))
                self.assertIn("--proto =https", download)
                self.assertIn("--proto-redir =https", download)
                self.assertIn(f"sudo installer -pkg {package} -target /", log)
                self.assertIn(f"sudo-file {package}", log)
                self.assertFalse(any("unexpected-tool" in line for line in log), log)
                self.assertIn("Installed skv-shim 0.1.0.", result.stdout)
                self.assertIn("skv-shim --version", result.stdout)
                self.assertIn("skv-shim connect --server-url", result.stdout)
                self.assertIn("--auth-key-stdin", result.stdout)
                self.assertNotIn("skv-shim install:", result.stderr)
                self.assertFalse(self.path_exists(str(Path(package).parent)), package)

    def test_ubuntu_install_default_and_pinned(self):
        cases = [((), "0.1.0"), (("--version", "1.2.3"), "1.2.3")]
        for args, version in cases:
            with self.subTest(args=args):
                bin_dir = self.make_stubs(os_name="Linux", arch="x86_64")
                result = self.run_script(bin_dir, args)
                self.assertEqual(result.returncode, 0, result.stderr)
                log = self.calls(bin_dir)
                has_latest = any("/releases/latest" in line for line in log if line.startswith("curl "))
                self.assertEqual(has_latest, not args)
                asset = f"skv-shim_{version}_amd64.deb"
                package = next(line.split(" ", 1)[1] for line in log if line.startswith("download-file "))
                self.assertTrue(package.endswith("/" + asset), package)
                download = next(line for line in log if line.startswith("curl ")
                                and line.endswith(f"{RELEASES}/download/v{version}/{asset}"))
                self.assertIn("--proto =https", download)
                self.assertIn("--proto-redir =https", download)
                if has_latest:
                    latest = next(line for line in log if line.startswith("curl ")
                                  and "/releases/latest" in line)
                    self.assertIn("--proto =https", latest)
                    self.assertIn("--proto-redir =https", latest)
                self.assertIn(f"sudo apt-get install -y {package}", log)
                self.assertIn(f"sudo-file {package}", log)
                self.assertIn(f"Installed skv-shim {version}.", result.stdout)
                self.assertFalse(self.path_exists(str(Path(package).parent)), package)

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "requires Linux root and _apt")
    def test_ubuntu_apt_access(self):
        for mask in ("022", "077"):
            with self.subTest(mask=mask):
                bin_dir = self.make_stubs(os_name="Linux", arch="x86_64")
                write_executable(bin_dir / "sudo", """set -eu
test "$1" = apt-get
runuser -u _apt -- sh -ec '
    cat "$1" >/dev/null
    test ! -w "$1"
    test ! -w "${1%/*}"
' sh "$4"
""")
                env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", TMPDIR=str(self.root))
                result = subprocess.run([SH, "-c", 'umask "$1"; exec sh "$2"', "sh", mask, str(INSTALL_SH)],
                                        env=env, text=True, capture_output=True)
                package = next(c.split(" ", 1)[1] for c in self.calls(bin_dir) if c.startswith("download-file "))
                self.assertFalse(Path(package).parent.exists())
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)

    def test_ubuntu_user_service(self):
        bin_dir = self.make_stubs(os_name="Linux", arch="x86_64")
        home = self.root / "home"
        home.mkdir()
        for count in (1, 2):
            result = self.run_script(bin_dir, env_extra={"HOME": str(home), "XDG_CONFIG_HOME": str(home)})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("User service active", result.stdout)
            self.assertIn("systemctl --user status skv-shim.service", result.stdout)
            calls = self.calls(bin_dir)
            self.assertEqual([c for c in calls if c.startswith(("systemctl ", "loginctl "))], [
                "systemctl --user daemon-reload",
                "systemctl --user show --property=Wants --value default.target",
                "systemctl --user show --property=LoadState --value skv-shim.service",
                "systemctl --user start skv-shim.service",
                "systemctl --user is-active --quiet skv-shim.service",
            ] * count)
            self.assertFalse(any(c.startswith("sudo ") and not c.startswith("sudo apt-get ") for c in calls))
            self.assertEqual(list(home.iterdir()), [])

    def test_ubuntu_user_service_unavailable(self):
        steps = ["daemon-reload", "show", "show", "start", "is-active"]
        for count, step in enumerate(["root", "daemon-reload", "missing", "masked", "start", "is-active"]):
            with self.subTest(step=step):
                bin_dir = self.make_stubs(os_name="Linux", arch="x86_64")
                env = {"TEST_UID": "0"} if step == "root" else {"FAIL_STEP": step}
                result = self.run_script(bin_dir, env_extra=env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Installed skv-shim", result.stdout)
                self.assertNotIn("User service active", result.stdout)
                self.assertIn("systemctl --user status skv-shim.service", result.stderr)
                calls = self.calls(bin_dir)
                self.assertEqual([c.split()[2] for c in calls if c.startswith("systemctl ")],
                                 steps[:count])
                self.assertFalse(any("loginctl" in c or "sudo systemctl" in c for c in calls))

    def test_ubuntu_install_failures(self):
        for stage in ("download", "chmod", "install"):
            with self.subTest(stage=stage):
                bin_dir = self.make_stubs(os_name="Linux", arch="x86_64", install_fail=stage == "install")
                if stage == "chmod":
                    write_executable(bin_dir / "chmod", "exit 1\n")
                if stage == "download":
                    with (bin_dir / "curl").open("a") as script:
                        script.write("exit 22\n")
                result = self.run_script(bin_dir, ("--version", "1.0.1"))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("skv-shim install:", result.stderr)
                calls = self.calls(bin_dir)
                package = next(c.split(" ", 1)[1] for c in calls if c.startswith("download-file "))
                self.assertFalse(self.path_exists(str(Path(package).parent)))
                self.assertEqual(any(c.startswith("sudo ") for c in calls), stage == "install")
                self.assertFalse(any(c.startswith(("systemctl ", "loginctl ")) for c in calls))

    def test_unsupported_platform_and_architecture(self):
        cases = [
            ("FreeBSD", "x86_64", "unsupported operating system"),
            ("Darwin", "armv7", "unsupported macOS architecture"),
            ("Linux", "aarch64", "unsupported Linux architecture"),
        ]
        for os_name, arch, message in cases:
            with self.subTest(os_name=os_name, arch=arch):
                bin_dir = self.make_stubs(os_name=os_name, arch=arch)
                result = self.run_script(bin_dir)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertFalse(any(line.startswith("curl ") for line in self.calls(bin_dir)))

    def test_missing_required_tools(self):
        cases = [
            ("Darwin", "arm64", "installer"),
            ("Linux", "x86_64", "apt-get"),
        ]
        for os_name, arch, tool in cases:
            with self.subTest(tool=tool):
                bin_dir = self.make_stubs(os_name=os_name, arch=arch, missing=(tool,))
                result = self.run_script(bin_dir)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"required command not found: {tool}", result.stderr)
                self.assertFalse(any(line.startswith("curl ") for line in self.calls(bin_dir)))

    def test_version_argument_validation(self):
        invalid = ["", "v0.1.0", "0.1", "0.1.2.3", "00.1.0", "0.01.0", "0.1.00",
                   "0.1.0-rc1", "0.1.0/../x", "0.1.0;id", "latest",
                   "0.1.0\n", "0.1.0\n../x", "0.1.0\r\n"]
        for index, value in enumerate(invalid):
            with self.subTest(version=value):
                bin_dir = self.make_stubs()
                # Windows command lines cannot carry newlines reliably; pass the
                # literal value from a generated shell script instead.
                wrapper = self.root / f"invalid-version-{index}.sh"
                wrapper.write_bytes(b"#!/bin/sh\nvalue='" + value.encode("utf-8")
                                    + b"'\nexec \"$1\" --version \"$value\"\n")
                env = dict(os.environ)
                env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
                result = subprocess.run([SH, str(wrapper), str(INSTALL_SH)], cwd=ROOT,
                                        env=env, text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("invalid version", result.stderr)
                self.assertFalse(any(line.startswith("curl ") for line in self.calls(bin_dir)))
        cases = [
            (("--version",), "--version requires a value"),
            (("--version", "0.1.0", "--version", "0.1.0"), "may be given only once"),
            (("0.1.0",), "unknown argument"),
            (("--bogus",), "unknown argument"),
        ]
        for args, message in cases:
            with self.subTest(args=args):
                bin_dir = self.make_stubs()
                result = self.run_script(bin_dir, args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertFalse(any(line.startswith("curl ") for line in self.calls(bin_dir)))
        bin_dir = self.make_stubs()
        result = self.run_script(bin_dir, ["--help"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Usage: install.sh", result.stdout)
        self.assertFalse(any(line.startswith("curl ") for line in self.calls(bin_dir)))

    def test_environment_variables_are_ignored(self):
        env = {"SKV_VERSION": "9.9.9", "SKV_REPO": "evil/repo",
               "SKV_RELEASE_URL": "https://evil.invalid/releases"}
        bin_dir = self.make_stubs()
        result = self.run_script(bin_dir, env_extra=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        downloads = [line for line in self.calls(bin_dir) if line.startswith("curl ") and "/download/" in line]
        self.assertEqual(len(downloads), 1, downloads)
        self.assertIn(f"{RELEASES}/download/v0.1.0/skv-shim-0.1.0.pkg", downloads[0])
        self.assertNotIn("9.9.9", downloads[0])
        bin_dir = self.make_stubs()
        result = self.run_script(bin_dir, ["--version", "0.2.0"], env_extra=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        downloads = [line for line in self.calls(bin_dir) if line.startswith("curl ") and "/download/" in line]
        self.assertEqual(len(downloads), 1, downloads)
        self.assertIn(f"{RELEASES}/download/v0.2.0/skv-shim-0.2.0.pkg", downloads[0])

    def test_download_failure_cleans_up(self):
        bin_dir = self.make_stubs(download_fail=True)
        result = self.run_script(bin_dir, ["--version", "0.1.0"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failed to download skv-shim-0.1.0.pkg", result.stderr)
        self.assertNotIn("Installed skv-shim", result.stdout)
        log = self.calls(bin_dir)
        self.assertFalse(any(line.startswith("sudo ") for line in log))
        download = next(line for line in log if line.startswith("curl ") and "/download/" in line)
        package = re.search(r"(/\S+skv-shim-0\.1\.0\.pkg)", download).group(1)
        self.assertFalse(self.path_exists(str(Path(package).parent)), package)

    def test_latest_resolution_failure(self):
        cases = [
            ({"latest_fail": True}, "could not resolve the latest skv-shim release"),
            ({"latest_url": f"{RELEASES}/tag/nightly"}, "could not resolve the latest release version"),
            ({"latest_url": f"{RELEASES}/tag/v01.2.3"}, "could not resolve the latest release version"),
        ]
        for kwargs, message in cases:
            with self.subTest(kwargs=kwargs):
                bin_dir = self.make_stubs(**kwargs)
                result = self.run_script(bin_dir)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertNotIn("Installed skv-shim", result.stdout)
                log = self.calls(bin_dir)
                self.assertFalse(any("/download/" in line for line in log if line.startswith("curl ")))
                self.assertFalse(any(line.startswith("sudo ") for line in log))

    def test_installer_failure_cleans_up(self):
        bin_dir = self.make_stubs(install_fail=True)
        result = self.run_script(bin_dir)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("skv-shim installation failed", result.stderr)
        self.assertNotIn("Installed skv-shim", result.stdout)
        log = self.calls(bin_dir)
        sudo = next(line for line in log if line.startswith("sudo installer "))
        package = sudo.split(" ")[3]
        self.assertFalse(self.path_exists(str(Path(package).parent)), package)


RUNNER = r"""
$ErrorActionPreference = 'Stop'
$script = __SCRIPT__
$log = __LOG__
function Add-Log([string]$text) { [System.IO.File]::AppendAllText($log, $text + [Environment]::NewLine) }
function Invoke-WebRequest {
    param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing, [int]$MaximumRedirection = 5)
    Add-Log ("Invoke-WebRequest " + $Uri + " " + $OutFile)
    if ($env:STUB_WEB_FAIL -eq 'all') { throw 'simulated web failure' }
    if ($env:STUB_WEB_FAIL -eq 'latest' -and $Uri -like '*/releases/latest') { throw 'simulated latest failure' }
    if ($env:STUB_WEB_FAIL -eq 'download' -and $Uri -notlike '*/releases/latest') { throw 'simulated download failure' }
    if ($Uri -like '*/releases/latest') {
        $location = $env:STUB_LATEST_LOCATION
        if (-not $location) { $location = "https://github.com/wugren/skv/releases/tag/" + $env:STUB_LATEST_TAG }
        $uriObj = New-Object System.Uri $location
        $base = New-Object psobject -Property @{ ResponseUri = $uriObj }
        return New-Object psobject -Property @{ BaseResponse = $base }
    }
    if ($OutFile) {
        if (Test-Path -LiteralPath $OutFile) { Remove-Item -LiteralPath $OutFile -Force }
        Set-Content -LiteralPath $OutFile -Value 'stub'
    }
    return $null
}
function Start-Process {
    param([string]$FilePath, [string[]]$ArgumentList, [string]$Verb, [switch]$Wait, [switch]$PassThru)
    $exists = Test-Path -LiteralPath $FilePath
    Add-Log ("Start-Process " + $FilePath + " | " + ($ArgumentList -join " ") + " | " + $Verb + " | Wait=" + $Wait + " | PassThru=" + $PassThru + " | exists=" + $exists)
    $code = 0
    if ($env:STUB_INSTALLER_EXIT) { $code = [int]$env:STUB_INSTALLER_EXIT }
    return New-Object psobject -Property @{ ExitCode = $code }
}
$global:LASTEXITCODE = 0
switch ($env:STUB_ARGS_MODE) {
    'version' { & $script -Version $env:STUB_ARG_VERSION }
    'empty' { & $script -Version '' }
    default { & $script }
}
exit $LASTEXITCODE
"""


class PowerShellInstallTests(unittest.TestCase):
    def setUp(self):
        if not POWERSHELL:
            self.skipTest("powershell is not available")
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.log = self.root / "calls.log"
        self.runner = self.root / "runner.ps1"
        runner = RUNNER.replace("__SCRIPT__", ps_quote(str(INSTALL_PS1)))
        runner = runner.replace("__LOG__", ps_quote(str(self.log)))
        self.runner.write_text(runner, encoding="ascii", newline="\r\n")

    def run_script(self, *, mode="none", version=None, tag="v0.1.0", fail=None,
                   exit_code=None, location=None, env_extra=None):
        if self.log.exists():
            self.log.unlink()
        env = dict(os.environ)
        for name in list(env):
            if name.startswith("STUB_"):
                del env[name]
        env["STUB_ARGS_MODE"] = mode
        env["STUB_LATEST_TAG"] = tag
        if version is not None:
            env["STUB_ARG_VERSION"] = version
        if fail:
            env["STUB_WEB_FAIL"] = fail
        if exit_code is not None:
            env["STUB_INSTALLER_EXIT"] = str(exit_code)
        if location:
            env["STUB_LATEST_LOCATION"] = location
        env.update(env_extra or {})
        return subprocess.run(
            [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-File", str(self.runner)],
            cwd=ROOT, env=env, text=True, capture_output=True)

    def calls(self):
        if not self.log.exists():
            return []
        return self.log.read_text(encoding="utf-8").splitlines()

    def test_script_has_no_exit_statement(self):
        command = (
            "$errors = $null; $tokens = $null; "
            "$ast = [System.Management.Automation.Language.Parser]::ParseFile("
            f"{ps_quote(str(INSTALL_PS1))}, [ref]$tokens, [ref]$errors); "
            "if (@($errors).Count) { "
            "$errors | ForEach-Object { [Console]::Error.WriteLine($_.Message) }; exit 2 }; "
            "$exits = @($ast.FindAll({ param($node) $node -is "
            "[System.Management.Automation.Language.ExitStatementAst] }, $true)); "
            "if ($exits.Count) { "
            "[Console]::Error.WriteLine(\"exit statements: $($exits.Count)\"); exit 3 }"
        )
        result = subprocess.run(
            [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", command],
            cwd=ROOT, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_failure_keeps_interactive_session_alive(self):
        stubs = self.root / "session-stubs.ps1"
        stubs.write_text(
            "function Invoke-WebRequest {\n"
            "    param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing, "
            "[int]$MaximumRedirection = 5)\n"
            "    throw 'simulated latest failure'\n"
            "}\n"
            "function Start-Process {\n"
            "    param([string]$FilePath, [string[]]$ArgumentList, [string]$Verb, "
            "[switch]$Wait, [switch]$PassThru)\n"
            "    throw 'unexpected installer start'\n"
            "}\n",
            encoding="ascii", newline="\r\n",
        )
        commands = (
            f". {ps_quote(str(stubs))}\n"
            f"iex (Get-Content -Raw -LiteralPath {ps_quote(str(INSTALL_PS1))})\n"
            "Write-Output 'SESSION-ALIVE'\n"
        )
        result = subprocess.run(
            [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", "-"],
            input=commands, cwd=ROOT, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SESSION-ALIVE", result.stdout)
        self.assertIn("skv-shim install:", result.stderr)
        self.assertIn("simulated latest failure", result.stderr)
        self.assertNotIn("Installed skv-shim", result.stdout)

    def test_windows_install_default_latest(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.calls()
        self.assertTrue(any(line.startswith("Invoke-WebRequest ") and "/releases/latest " in line
                            for line in log), log)
        download = next(line for line in log
                        if line.startswith("Invoke-WebRequest ") and "/download/" in line)
        self.assertIn(f"{RELEASES}/download/v0.1.0/skv-shim_0.1.0_amd64_Setup.exe", download)
        install = next(line for line in log if line.startswith("Start-Process "))
        self.assertIn("/VERYSILENT /SUPPRESSMSGBOXES /NORESTART", install)
        self.assertIn("| RunAs | Wait=True | PassThru=True |", install)
        self.assertIn("| exists=True", install)
        self.assertIn("Installed skv-shim 0.1.0.", result.stdout)
        self.assertIn("skv-shim --version", result.stdout)
        self.assertIn("skv-shim connect --server-url", result.stdout)
        self.assertIn("--auth-key-stdin", result.stdout)
        installer = install.split(" ", 1)[1].split(" | ", 1)[0]
        self.assertFalse(Path(installer).parent.exists(), installer)

    def test_windows_install_pinned_version(self):
        result = self.run_script(mode="version", version="0.2.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.calls()
        self.assertFalse(any("/releases/latest" in line for line in log), log)
        download = next(line for line in log
                        if line.startswith("Invoke-WebRequest ") and "/download/" in line)
        self.assertIn(f"{RELEASES}/download/v0.2.0/skv-shim_0.2.0_amd64_Setup.exe", download)
        self.assertIn("Installed skv-shim 0.2.0.", result.stdout)

    def test_rejects_unsupported_platform_and_architecture(self):
        cases = [
            ({"OS": "Linux"}, "unsupported operating system"),
            ({"PROCESSOR_ARCHITECTURE": "x86", "PROCESSOR_ARCHITEW6432": ""},
             "unsupported architecture"),
        ]
        for env_extra, message in cases:
            with self.subTest(env=env_extra):
                result = self.run_script(env_extra=env_extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertFalse(any(line.startswith(("Invoke-WebRequest ", "Start-Process "))
                                     for line in self.calls()))

    def test_version_validation(self):
        invalid = ["", "v0.1.0", "0.1", "0.1.2.3", "00.1.0", "0.01.0", "0.1.00",
                   "0.1.0-rc1", "0.1.0/../x", "latest",
                   "0.1.0\n", "0.1.0\n../x", "0.1.0\r\n"]
        for value in invalid:
            with self.subTest(version=value):
                result = self.run_script(mode="version", version=value)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("invalid version", result.stderr)
                self.assertFalse(any(line.startswith(("Invoke-WebRequest ", "Start-Process "))
                                     for line in self.calls()))
        result = self.run_script(mode="empty")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid version", result.stderr)
        self.assertFalse(any(line.startswith("Invoke-WebRequest ") for line in self.calls()))

    def test_environment_variables_are_ignored(self):
        env = {"SKV_VERSION": "9.9.9", "SKV_REPO": "evil/repo",
               "SKV_RELEASE_URL": "https://evil.invalid/releases"}
        result = self.run_script(env_extra=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        downloads = [line for line in self.calls()
                     if line.startswith("Invoke-WebRequest ") and "/download/" in line]
        self.assertEqual(len(downloads), 1, downloads)
        self.assertIn(f"{RELEASES}/download/v0.1.0/skv-shim_0.1.0_amd64_Setup.exe", downloads[0])
        self.assertNotIn("9.9.9", downloads[0])
        self.assertNotIn("evil", downloads[0])

    def test_failures_report_and_clean_up(self):
        result = self.run_script(fail="latest")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("skv-shim install:", result.stderr)
        self.assertIn("simulated latest failure", result.stderr)
        self.assertNotIn("Installed skv-shim", result.stdout)
        self.assertFalse(any(line.startswith("Start-Process ") for line in self.calls()))

        result = self.run_script(fail="download")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("skv-shim install:", result.stderr)
        self.assertNotIn("Installed skv-shim", result.stdout)
        log = self.calls()
        self.assertFalse(any(line.startswith("Start-Process ") for line in log))
        download = next(line for line in log
                        if line.startswith("Invoke-WebRequest ") and "/download/" in line)
        installer = download.split(" ")[2]
        self.assertFalse(Path(installer).parent.exists(), installer)

        result = self.run_script(exit_code=23)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exit code 23", result.stderr)
        self.assertNotIn("Installed skv-shim", result.stdout)
        log = self.calls()
        install = next(line for line in log if line.startswith("Start-Process "))
        installer = install.split(" ", 1)[1].split(" | ", 1)[0]
        self.assertFalse(Path(installer).parent.exists(), installer)

        for location in [f"{RELEASES}/tag/nightly", f"{RELEASES}/tag/v01.2.3"]:
            with self.subTest(location=location):
                result = self.run_script(location=location)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("could not resolve the latest release version", result.stderr)
                self.assertFalse(any("/download/" in line for line in self.calls()))


class DocumentationTests(unittest.TestCase):
    def test_docs_tag_validation_and_install_errors(self):
        docs = DOCS.read_text(encoding="utf-8")
        for required in [
            "`validate` 任务校验标签严格等于 `v` 加 `src/Cargo.toml` 的 `[workspace.package]` 版本",
            "非版本标签（如 `daily`、`releases/v1.0.0`）都会使校验失败",
            "后续 `server`、`shim`、`publish`、`release` 任务不运行",
            "并与触发构建的标签版本一致（`validate` 已校验）",
            "`install.ps1` 不调用 `exit`",
            "不会关闭当前 PowerShell 窗口或会话",
        ]:
            with self.subTest(required=required):
                self.assertIn(required, docs)
        for removed in [
            "其他标签只生成归档与 Actions Artifacts",
            "同版本打不同标签不会改变安装版本",
        ]:
            with self.subTest(removed=removed):
                self.assertNotIn(removed, docs)

    def test_docs_install_commands(self):
        docs = DOCS.read_text(encoding="utf-8")
        for required in [
            "install.sh", "install.ps1", "仓库源码路径",
            f"curl -fsSL {INSTALL_SH_URL} | sh",
            "sh -s -- --version 0.1.0",
            f"irm {INSTALL_PS1_URL} | iex",
            f'iex "& {{ $(irm {INSTALL_PS1_URL}) }} -Version 0.1.0"',
            "skv-shim --version", "skv-shim connect --server-url", "--auth-key-stdin",
            "只负责安装", "不读取环境变量", "未签名",
        ]:
            with self.subTest(required=required):
                self.assertIn(required, docs)
        for removed in ["powershell -ExecutionPolicy Bypass", "powershell -Command",
                        "[scriptblock]::Create", "两个安装脚本附件",
                        f"{RELEASES}/latest/download/install.sh",
                        f"{RELEASES}/latest/download/install.ps1"]:
            self.assertNotIn(removed, docs)

    def test_readme_install_and_server(self):
        readme = README.read_text(encoding="utf-8")
        for required in [
            f"curl -fsSL {INSTALL_SH_URL} | sh",
            "sh -s -- --version 0.1.0",
            f"irm {INSTALL_PS1_URL} | iex",
            f'iex "& {{ $(irm {INSTALL_PS1_URL}) }} -Version 0.1.0"',
            "不读取环境变量",
            "skv-shim --version",
            "skv-shim connect --server-url https://skv.example.invalid --auth-key-stdin",
            "skv-shim add <host>",
            "ghcr.io/wugren/skv-server",
            "docker pull", "docker run",
            "--config /var/lib/skv-server/config.yaml",
            "127.0.0.1:8080:8080",
            "HTTPS",
            "BuckyOS",
            "--pikg",
            "src/skv-server/config.example.yaml",
            "src/skv-shim/config.example.yaml",
            "docs/modules/ssh-agent.md",
            "https://github.com/wugren/skv/releases",
        ]:
            with self.subTest(required=required):
                self.assertIn(required, readme)
        for removed in ["powershell -ExecutionPolicy Bypass", "powershell -Command",
                        "[scriptblock]::Create",
                        f"{RELEASES}/latest/download/install.sh",
                        f"{RELEASES}/latest/download/install.ps1"]:
            self.assertNotIn(removed, readme)


if __name__ == "__main__":
    unittest.main()

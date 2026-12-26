"""Offline tests for pulling and verifying the remote Docker image while packaging the App."""

from contextlib import redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import package
import pack_app
import test_pikg_image as fixtures


PROJECT = json.loads((ROOT / "dapp_meta" / "pikg.json").read_text(encoding="utf-8"))
APP = json.loads((ROOT / "dapp_meta" / "app.json").read_text(encoding="utf-8"))
IMAGE = PROJECT["sub_pkgs"]["amd64_docker_image"]["source"]["image"]
OWNER = APP["owner"]
REMOTE_DIGEST = "sha256:" + "e" * 64
OTHER_DIGEST = "sha256:" + "d" * 64


def image_repository(reference):
    repo = reference.split("@", 1)[0]
    slash = repo.rfind("/")
    colon = repo.rfind(":")
    return repo[:colon] if colon > slash else repo


REPOSITORY = image_repository(IMAGE)
PULL = ["docker", "pull", "--platform", "linux/amd64", IMAGE]
INSPECT = ["docker", "image", "inspect", IMAGE]
AMD64 = {
    "Os": "linux",
    "Architecture": "amd64",
    "Id": "sha256:" + "1" * 64,
    "RepoDigests": [f"{REPOSITORY}@{REMOTE_DIGEST}"],
}
ARM64 = {
    "Os": "linux",
    "Architecture": "arm64",
    "Id": "sha256:" + "2" * 64,
    "RepoDigests": [f"{REPOSITORY}@{REMOTE_DIGEST}"],
}
OCI_FILES, OCI_INFO = fixtures.make_oci_files()
FIXTURE_PAYLOAD = fixtures.pack_tar_gz(OCI_FILES)


class FakeDocker:
    def __init__(self, local=None, pull_returncode=0, pull_stdout=None, after_pull=AMD64,
                 info_valid=True, change_after_pack=False, pack_content=None):
        self.local = local
        self.pull_returncode = pull_returncode
        self.pull_stdout = (f"Digest: {REMOTE_DIGEST}\n" if pull_stdout is None
                            else pull_stdout)
        self.after_pull = after_pull
        self.info_valid = info_valid
        self.change_after_pack = change_after_pack
        self.pack_content = pack_content
        self.calls = []
        self.pulls = 0
        self.packs = 0
        self.info_config_digest = None

    def inspect(self, command, **kwargs):
        self.calls.append(list(command))
        if command[:3] != ["docker", "image", "inspect"] or len(command) != 4:
            raise AssertionError(f"unexpected check_output: {command}")
        details = self.local if not self.pulls else self.after_pull
        if details is None:
            raise subprocess.CalledProcessError(
                1, command, stderr="Error response from daemon: No such image")
        if self.change_after_pack and self.packs:
            details = dict(details, Id="sha256:" + "f" * 64)
        return json.dumps([details]).encode()

    def run(self, command, **kwargs):
        self.calls.append(list(command))
        if command[:2] == ["docker", "pull"]:
            self.pulls += 1
            return subprocess.CompletedProcess(
                command, self.pull_returncode, self.pull_stdout, "")
        if command[:4] == ["node", "node_modules/buckyos/cli/launcher.mjs", "--non-interactive", "pikg"]:
            action = command[4]
            if action == "build":
                data = {"dist_dir": "dist"}
            elif action == "pack":
                self.packs += 1
                packaged = Path(kwargs["cwd"]) / "dist" / PROJECT["pikg_file"]
                packaged.parent.mkdir(parents=True, exist_ok=True)
                if self.pack_content is not None:
                    packaged.write_bytes(self.pack_content)
                else:
                    fixtures.write_pikg(packaged, FIXTURE_PAYLOAD, OCI_INFO["manifest_digest"])
                data = {
                    "pikg_path": "dist/" + PROJECT["pikg_file"],
                    "pikg_digest": "stale-digest",
                    "validation": "passed",
                }
            elif action == "info":
                info_path = Path(kwargs["cwd"]) / command[5]
                try:
                    entries = fixtures.read_entries(info_path)
                    appdoc = json.loads(entries["APPDOC.json"])
                    self.info_config_digest = appdoc["pkg_list"]["amd64_docker_image"]["docker_image_digest"]
                except (KeyError, OSError, ValueError):
                    self.info_config_digest = None
                data = {"valid": self.info_valid}
            else:
                raise AssertionError(f"unexpected pikg action: {action}")
            return subprocess.CompletedProcess(
                command, 0, json.dumps({"ok": True, "data": data}).encode(), b"")
        raise AssertionError(f"unexpected run: {command}")


class RemoteImagePull(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.output = Path(temp.name) / PROJECT["pikg_file"]

    def run_pack(self, docker):
        with patch.object(package, "install_tools"), \
             patch.object(package.subprocess, "check_output", side_effect=docker.inspect), \
             patch.object(package.subprocess, "run", side_effect=docker.run):
            return package.pack_image(OWNER, self.output, announce=False)

    def assert_normalized_output(self, result, expected_image_id):
        self.assertEqual(result["image_id"], expected_image_id)
        self.assertTrue(self.output.is_file())
        self.assertEqual(
            result["pikg_digest"],
            "sha256:" + hashlib.sha256(self.output.read_bytes()).hexdigest(),
        )
        entries = fixtures.read_entries(self.output)
        appdoc = json.loads(entries["APPDOC.json"])
        self.assertEqual(
            appdoc["pkg_list"]["amd64_docker_image"]["docker_image_digest"],
            OCI_INFO["config_digest"],
        )

    def test_missing_image_pulls_linux_amd64_once(self):
        docker = FakeDocker(local=None, after_pull=AMD64)
        result = self.run_pack(docker)
        self.assert_normalized_output(result, AMD64["Id"])
        self.assertEqual(docker.info_config_digest, OCI_INFO["config_digest"])
        self.assertEqual(docker.calls[0], PULL)
        self.assertEqual(docker.calls[1], INSPECT)
        self.assertEqual(
            [call for call in docker.calls if call[:1] == ["docker"]],
            [PULL, INSPECT, INSPECT],
        )
        self.assertEqual(docker.pulls, 1)

    def test_stale_local_image_is_pulled_and_verified_before_pack(self):
        stale = dict(AMD64, Id="sha256:" + "9" * 64,
                     RepoDigests=[f"{REPOSITORY}@{OTHER_DIGEST}"])
        docker = FakeDocker(local=stale, after_pull=AMD64)
        result = self.run_pack(docker)
        self.assert_normalized_output(result, AMD64["Id"])
        self.assertEqual(docker.info_config_digest, OCI_INFO["config_digest"])
        self.assertEqual(docker.calls[0], PULL)
        self.assertEqual(docker.calls[1], INSPECT)
        self.assertEqual(docker.pulls, 1)

    def test_wrong_platform_local_image_is_refreshed_by_pull(self):
        docker = FakeDocker(local=ARM64, after_pull=AMD64)
        result = self.run_pack(docker)
        self.assert_normalized_output(result, AMD64["Id"])
        self.assertEqual(docker.calls[0], PULL)
        self.assertEqual(docker.pulls, 1)

    def test_missing_or_malformed_remote_digest_fails_before_pack(self):
        for stdout in ["", "Status: Image is up to date\n", "Digest: not-a-digest\n"]:
            with self.subTest(stdout=stdout):
                if self.output.exists():
                    self.output.unlink()
                docker = FakeDocker(after_pull=AMD64, pull_stdout=stdout)
                with self.assertRaisesRegex(ValueError, "cannot verify remote Docker image tag"):
                    self.run_pack(docker)
                self.assertEqual(docker.calls, [PULL])
                self.assertEqual(docker.pulls, 1)
                self.assertEqual(docker.packs, 0)
                self.assertFalse(self.output.exists())

    def test_local_repo_digest_mismatch_fails_before_pack(self):
        for repo_digests in [[], [f"{REPOSITORY}@{OTHER_DIGEST}"]]:
            with self.subTest(repo_digests=repo_digests):
                if self.output.exists():
                    self.output.unlink()
                pulled = dict(AMD64, RepoDigests=repo_digests)
                docker = FakeDocker(after_pull=pulled)
                with self.assertRaisesRegex(ValueError, "does not match remote tag"):
                    self.run_pack(docker)
                self.assertEqual(docker.calls, [PULL, INSPECT])
                self.assertEqual(docker.pulls, 1)
                self.assertEqual(docker.packs, 0)
                self.assertFalse(self.output.exists())

    def test_pulled_wrong_platform_fails_before_pack(self):
        docker = FakeDocker(after_pull=ARM64)
        with self.assertRaisesRegex(ValueError, "expected the existing linux/amd64 image"):
            self.run_pack(docker)
        self.assertEqual(docker.calls, [PULL, INSPECT])
        self.assertEqual(docker.pulls, 1)
        self.assertEqual(docker.packs, 0)
        self.assertFalse(self.output.exists())

    def test_pull_failure_is_single_attempt_without_output(self):
        docker = FakeDocker(pull_returncode=1)
        with self.assertRaisesRegex(ValueError, "cannot pull Docker image"):
            self.run_pack(docker)
        self.assertEqual(docker.calls, [PULL])
        self.assertEqual(docker.pulls, 1)
        self.assertEqual(docker.packs, 0)
        self.assertFalse(self.output.exists())

    def test_normalization_precedes_validation_and_failure_writes_no_output(self):
        docker = FakeDocker(after_pull=AMD64, info_valid=False)
        with self.assertRaisesRegex(ValueError, "PIKG verification failed"):
            self.run_pack(docker)
        self.assertEqual(docker.info_config_digest, OCI_INFO["config_digest"])
        self.assertFalse(self.output.exists())

    def test_invalid_generated_pikg_writes_no_output(self):
        docker = FakeDocker(after_pull=AMD64, pack_content=b"not-a-pikg")
        with self.assertRaisesRegex(ValueError, "cannot open PIKG archive"):
            self.run_pack(docker)
        self.assertFalse(self.output.exists())

    def test_changed_docker_image_id_writes_no_output(self):
        docker = FakeDocker(after_pull=AMD64, change_after_pack=True)
        with self.assertRaisesRegex(ValueError, "PIKG verification failed"):
            self.run_pack(docker)
        self.assertEqual(docker.info_config_digest, OCI_INFO["config_digest"])
        self.assertFalse(self.output.exists())


class PullFailureEntry(unittest.TestCase):
    def test_pack_app_stops_after_single_failed_pull(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        meta = root / "dapp_meta"
        meta.mkdir()
        for name in ("app.json", "pikg.json"):
            (meta / name).write_bytes((ROOT / "dapp_meta" / name).read_bytes())
        dist = root / "dist"
        dist.mkdir()
        target = dist / PROJECT["pikg_file"]
        target.write_bytes(b"previous-package")
        original_load = pack_app.load_metadata
        calls = []

        def inspect(command, **kwargs):
            calls.append(list(command))
            raise AssertionError(f"unexpected inspect after failed pull: {command}")

        def run(command, **kwargs):
            calls.append(list(command))
            if command == PULL:
                return subprocess.CompletedProcess(command, 1, "", "denied")
            raise AssertionError(f"unexpected command: {command}")

        stderr = io.StringIO()
        with patch.object(pack_app, "ROOT", root), \
             patch.object(pack_app, "DIST", dist), \
             patch.object(pack_app, "load_metadata", lambda: original_load(root)), \
             patch.object(package.subprocess, "check_output", side_effect=inspect), \
             patch.object(package.subprocess, "run", side_effect=run), \
             redirect_stderr(stderr):
            code = pack_app.main([])
        self.assertNotEqual(code, 0)
        self.assertIn("cannot pull Docker image " + IMAGE, stderr.getvalue())
        self.assertEqual(calls, [PULL])
        self.assertEqual(target.read_bytes(), b"previous-package")
        self.assertEqual(list(dist.glob(".pack-*")), [])


class Documentation(unittest.TestCase):
    def test_documents_remote_tag_pull_and_verification(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        docs = (ROOT / "docs/modules/ssh-agent.md").read_text(encoding="utf-8")
        for text in (readme, docs):
            for part in ["总是拉取", "核对", "远端 tag", "linux/amd64",
                         "docker login ghcr.io", "拉取或核对失败", "保留已有离线包"]:
                self.assertIn(part, text)


if __name__ == "__main__":
    unittest.main()

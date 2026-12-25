"""Offline tests for the skv-agent App publish script and its contracts."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import py_compile
import subprocess
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import pack_app
import publish_app


CLI_FIXTURE = '''"""Offline stand-in for the installed CLI. Record every call before replying."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys

args = sys.argv[1:]
with Path(os.environ["PUBLISH_CALLS"]).open("a", encoding="utf-8") as log:
    log.write(json.dumps(args) + "\\n")
case = os.environ.get("PUBLISH_CASE", "success")


def fail(code, message="secret-marker"):
    print(json.dumps({"ok": False, "error": {"code": code, "message": message}}))
    print("secret-marker", file=sys.stderr)
    raise SystemExit(1)


def package(file):
    path = Path(file)
    if not path.is_file():
        fail("INVALID_PACKAGE")
    app = json.loads(Path("dapp_meta/app.json").read_text(encoding="utf-8"))
    app["app_doc_object_id"] = "object-" + app["did"]
    payload = path.read_bytes()
    return {
        "valid": True,
        "app": app,
        "pikg_digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
    }


if args[:2] != ["--output", "json"]:
    fail("OUTPUT_REQUIRED")
rest = args[2:]
if rest == ["command", "describe", "app", "publish"]:
    syntax = "buckyos app publish <dir>" if case == "old-cli" else "buckyos app publish <pikg>"
    data = {"syntax": syntax}
elif rest[:2] == ["pikg", "info"] and len(rest) == 3:
    data = package(rest[2])
elif rest == ["config", "check", "--effective"]:
    if case == "no-config":
        fail("PROFILE_NOT_FOUND")
    effective = {
        "zone": "prod.example.com",
        "endpoint": "https://prod.example.com/",
        "default_protocol": "https://",
    }
    if case == "no-zone":
        effective["zone"] = None
    if case == "no-endpoint":
        effective["endpoint"] = None
    if case == "local-endpoint":
        effective["endpoint"] = "http://localhost/"
    if case == "object-endpoint":
        effective["endpoint"] = {"url": "https://prod.example.com/"}
    if case == "http-protocol":
        effective["default_protocol"] = "http://"
    data = {"valid": True, "profile_count": 1, "effective": effective}
elif rest[-2:] == ["auth", "whoami"]:
    if case == "unauthorized":
        fail("AUTH_REQUIRED")
    zone = rest[rest.index("--zone") + 1] if "--zone" in rest else "prod.example.com"
    data = {
        "zone": "other.example.com" if case == "other-session" else zone,
        "principal_kind": "device" if case == "device" else "user",
        "principal": "secret-marker",
    }
elif len(rest) >= 3 and rest[-3:-1] == ["app", "publish"]:
    info = package(rest[-1])
    submitted = os.environ.get("PUBLISH_SUBMITTED")
    if submitted:
        shutil.copyfile(rest[-1], submitted)
    if case == "auth-failure":
        fail("OPERATION_FAILED", "RPC call error: Invalid password secret-marker")
    if case == "upload-failed":
        fail("PIKG_UPLOAD_FAILED")
    if case == "conflict":
        fail("VERSION_CONFLICT")
    if case == "conflict-text":
        fail("OPERATION_FAILED", "RPC call error: Failed due to reason: same_version_different_content: secret-marker")
    if case == "failure":
        fail("UNKNOWN_CODE")
    if case == "timeout":
        fail("TIMEOUT")
    if case == "unreadable":
        print("secret-marker")
        raise SystemExit(0)
    entry = {
        "version": info["app"]["version"],
        "pikg_digest": info["pikg_digest"],
        "app_doc_object_id": info["app"]["app_doc_object_id"],
    }
    if case == "bad-version":
        entry["version"] = "9.9.9"
    if case == "bad-digest":
        entry["pikg_digest"] = "sha256:" + "0" * 64
    if case == "bad-doc":
        entry["app_doc_object_id"] = "other"
    reason = "write_failed"
    if case == "unknown-reason":
        reason = "secret-marker"
    if case == "object-reason":
        reason = {"value": "secret-marker"}
    did = {
        "published": case not in {"unsigned", "unknown-reason", "object-reason"},
        "reason": reason,
        "app_did": "did:bns:skv-agent.other" if case == "wrong-did" else info["app"]["did"],
    }
    if case == "no-entry":
        data = {"entry": None, "did": did}
    elif case == "entry-list":
        data = {"entry": [], "did": did}
    else:
        data = {"entry": entry, "did": None if case == "no-did" else did}
else:
    fail("UNKNOWN_COMMAND")
print(json.dumps({"ok": True, "data": data}))
'''


class PublishFixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        meta = self.root / "dapp_meta"
        meta.mkdir()
        for name in ("app.json", "pikg.json"):
            (meta / name).write_bytes((ROOT / "dapp_meta" / name).read_bytes())
        self.app = json.loads((meta / "app.json").read_text(encoding="utf-8"))
        self.project = json.loads((meta / "pikg.json").read_text(encoding="utf-8"))
        self.did = f"did:bns:{self.app['name']}.{self.app['owner'].removeprefix('did:bns:')}"
        self.filename = self.project["pikg_file"]
        self.dist = self.root / "dist"
        self.dist.mkdir()
        self.offline = self.dist / self.filename
        self.offline.write_bytes(b"offline-previous")
        self.payload = b"pikg-payload"
        self.digest = "sha256:" + hashlib.sha256(self.payload).hexdigest()
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        fixture = self.root / "cli_fixture.py"
        fixture.write_text(CLI_FIXTURE, encoding="utf-8")
        if os.name == "nt":
            cli = bin_dir / "buckyos.cmd"
            cli.write_text(f'@"{sys.executable}" "{fixture}" %*\n', encoding="utf-8")
        else:
            cli = bin_dir / "buckyos"
            cli.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fixture}" "$@"\n', encoding="utf-8")
            cli.chmod(0o755)
        self.calls_path = self.root / "calls.jsonl"
        self.submitted = self.root / "submitted.pikg"

    def fake_build(self, app, project, output):
        Path(output).write_bytes(self.payload)
        return {
            "image_id": "sha256:" + "0" * 64,
            "pikg_digest": hashlib.sha256(self.payload).hexdigest(),
        }

    def run_main(self, *, case="success", argv=None, build=None, verify=None,
                 metadata=None, cli_root=None):
        self.calls_path.unlink(missing_ok=True)
        self.submitted.unlink(missing_ok=True)
        env = {
            **os.environ,
            "BUCKYOS_ROOT": str(cli_root or self.root),
            "PUBLISH_CALLS": str(self.calls_path),
            "PUBLISH_SUBMITTED": str(self.submitted),
            "PUBLISH_CASE": case,
        }
        stdout = io.StringIO()
        stderr = io.StringIO()
        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, env, clear=False))
            stack.enter_context(patch.object(publish_app, "ROOT", self.root))
            stack.enter_context(patch.object(pack_app, "ROOT", self.root))
            stack.enter_context(patch.object(pack_app, "DIST", self.dist))
            if build is None:
                stack.enter_context(patch.object(pack_app, "build_package", side_effect=self.fake_build))
            else:
                stack.enter_context(patch.object(pack_app, "build_package", side_effect=build))
            if metadata is not None:
                stack.enter_context(patch.object(pack_app, "load_metadata", side_effect=metadata))
            if verify is None:
                stack.enter_context(patch.object(publish_app, "verify_zone"))
            else:
                stack.enter_context(patch.object(publish_app, "verify_zone", side_effect=verify))
            stack.enter_context(redirect_stdout(stdout))
            stack.enter_context(redirect_stderr(stderr))
            code = publish_app.main([] if argv is None else argv)
        calls = []
        if self.calls_path.exists():
            calls = [json.loads(line) for line in self.calls_path.read_text(encoding="utf-8").splitlines()]
        return code, stdout.getvalue() + stderr.getvalue(), calls

    @staticmethod
    def publish_calls(calls):
        return [call for call in calls if call[-3:-1] == ["app", "publish"]]


class Publication(PublishFixture):
    def test_success_default_and_zone(self):
        for zone, case in ((None, "success"), (None, "no-endpoint"), ("zone.example.com", "success")):
            with self.subTest(zone=zone, case=case):
                code, output, calls = self.run_main(
                    case=case, argv=[] if zone is None else ["--zone", zone]
                )
                self.assertEqual(code, 0, output)
                self.assertNotIn("secret-marker", output)
                host = zone or "prod.example.com"
                endpoint = "https://" + host
                base = ["--output", "json"]
                flags = ["--zone", host, "--endpoint", endpoint]
                self.assertEqual(calls[0], base + ["command", "describe", "app", "publish"])
                self.assertEqual(calls[1][:4], base + ["pikg", "info"])
                package = Path(calls[1][4])
                self.assertEqual(package.name, self.filename)
                self.assertEqual(package.parent.parent, Path("dist"))
                self.assertTrue(package.parent.name.startswith(".publish-"))
                if zone is None:
                    self.assertEqual(calls[2], base + ["config", "check", "--effective"])
                    rest = calls[3:]
                else:
                    rest = calls[2:]
                self.assertEqual(rest, [
                    base + flags + ["auth", "whoami"],
                    base + flags + ["app", "publish", calls[1][4]],
                ])
                self.assertNotIn("--profile", json.dumps(calls))
                self.assertEqual(len(self.publish_calls(calls)), 1)
                self.assertEqual(self.submitted.read_bytes(), self.payload)
                self.assertEqual(self.offline.read_bytes(), b"offline-previous")
                self.assertEqual(list(self.dist.glob(".publish-*")), [])
                self.assertIn(f"Publishing {self.did} v{self.app['version']} to {endpoint} ({self.digest})", output)
                self.assertIn("Sign in again when prompted", output)
                self.assertIn(
                    f"Published {self.did} v{self.app['version']} and verified App DID publication.",
                    output,
                )


class PackagingFailure(PublishFixture):
    def test_preserves_package_for_pack_and_publish(self):
        original_load = pack_app.load_metadata
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch.object(pack_app, "ROOT", self.root), \
             patch.object(pack_app, "DIST", self.dist), \
             patch.object(pack_app, "load_metadata", lambda: original_load(self.root)), \
             patch.object(pack_app.packaging, "pack_image", side_effect=ValueError("PIKG build failed")), \
             redirect_stdout(stdout), redirect_stderr(stderr):
            code = pack_app.main([])
        self.assertNotEqual(code, 0)
        self.assertIn("PIKG build failed", stderr.getvalue())
        self.assertEqual(self.offline.read_bytes(), b"offline-previous")
        self.assertEqual(list(self.dist.glob(".pack-*")), [])
        stderr = io.StringIO()
        with patch.object(pack_app, "ROOT", self.root), \
             patch.object(pack_app, "DIST", self.dist), \
             patch.object(pack_app, "load_metadata", lambda: original_load(self.root)), \
             patch.object(pack_app.packaging, "pack_image", return_value={"image_id": "x", "pikg_digest": "y"}), \
             redirect_stderr(stderr):
            code = pack_app.main([])
        self.assertNotEqual(code, 0)
        self.assertIn("did not produce", stderr.getvalue())
        self.assertEqual(self.offline.read_bytes(), b"offline-previous")
        self.assertEqual(list(self.dist.glob(".pack-*")), [])
        code, output, calls = self.run_main(build=pack_app.PackError("PIKG build failed"))
        self.assertNotEqual(code, 0)
        self.assertIn("PIKG build failed", output)
        self.assertEqual(calls, [])
        self.assertFalse(self.submitted.exists())
        self.assertEqual(self.offline.read_bytes(), b"offline-previous")
        self.assertEqual(list(self.dist.glob(".publish-*")), [])


class Validation(PublishFixture):
    def test_invalid_metadata_and_package(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        meta = root / "dapp_meta"
        meta.mkdir()
        base_app = json.loads((ROOT / "dapp_meta/app.json").read_text(encoding="utf-8"))
        base_project = json.loads((ROOT / "dapp_meta/pikg.json").read_text(encoding="utf-8"))

        def write(app, project):
            (meta / "app.json").write_text(json.dumps(app), encoding="utf-8")
            (meta / "pikg.json").write_text(json.dumps(project), encoding="utf-8")

        def app_with(**changes):
            value = dict(base_app)
            value.update(changes)
            return value

        def project_with(**changes):
            value = json.loads(json.dumps(base_project))
            value.update(changes)
            return value

        write(base_app, base_project)
        expected, project = pack_app.load_metadata(root)
        self.assertEqual(expected["did"], "did:bns:skv-agent.wugren")
        self.assertEqual(project["pikg_file"], "skv-agent-0.1.0.pikg")
        invalid_meta = [
            (app_with(owner="did:bns:example"), base_project),
            (app_with(owner="did:bns:Bad"), base_project),
            (app_with(did="did:bns:skv-agent.other"), base_project),
            (app_with(name=""), base_project),
            (base_app, project_with(pikg_file="skv-agent-0.1.1.pikg")),
            (base_app, project_with(sub_pkgs={})),
            (base_app, project_with(sub_pkgs=[])),
            (base_app, project_with(sub_pkgs={"amd64_docker_image": []})),
            (base_app, project_with(sub_pkgs={"amd64_docker_image": {"source": None}})),
            (base_app, project_with(sub_pkgs={"amd64_docker_image": {"source": {"image": 123}}})),
        ]
        for app, project_value in invalid_meta:
            with self.subTest(app=app, project=project_value):
                write(app, project_value)
                with self.assertRaises(pack_app.PackError):
                    pack_app.load_metadata(root)
        (meta / "app.json").write_text("{", encoding="utf-8")
        with self.assertRaises(pack_app.PackError):
            pack_app.load_metadata(root)

        info = {
            "valid": True,
            "app": {
                "name": expected["name"],
                "owner": expected["owner"],
                "did": expected["did"],
                "version": expected["version"],
                "app_doc_object_id": "object",
            },
            "pikg_digest": "sha256:" + "a" * 64,
        }
        publish_app.validate_package(info, expected)
        invalid_info = []
        for key, value in [
            ("valid", False),
            ("valid", None),
            ("pikg_digest", "sha256:xyz"),
            ("pikg_digest", None),
            ("app", None),
        ]:
            broken = json.loads(json.dumps(info))
            broken[key] = value
            invalid_info.append(broken)
        for field, value in [
            ("name", "other"),
            ("owner", "did:bns:other"),
            ("did", "did:bns:skv-agent.other"),
            ("version", "9.9.9"),
            ("app_doc_object_id", None),
        ]:
            broken = json.loads(json.dumps(info))
            broken["app"][field] = value
            invalid_info.append(broken)
        for broken in invalid_info:
            with self.subTest(info=broken):
                with self.assertRaises(publish_app.PublishError):
                    publish_app.validate_package(broken, expected)

        code, output, calls = self.run_main(
            metadata=pack_app.PackError("invalid owner DID in dapp_meta/app.json")
        )
        self.assertNotEqual(code, 0)
        self.assertIn("invalid owner DID", output)
        self.assertEqual(calls, [])
        self.assertFalse(self.submitted.exists())
        self.assertEqual(self.offline.read_bytes(), b"offline-previous")
        self.assertEqual(list(self.dist.glob(".publish-*")), [])
        stderr = io.StringIO()
        with patch.object(pack_app, "ROOT", self.root), \
             patch.object(pack_app, "DIST", self.dist), \
             patch.object(pack_app, "load_metadata", side_effect=pack_app.PackError("invalid owner DID")), \
             redirect_stderr(stderr):
            code = pack_app.main([])
        self.assertNotEqual(code, 0)
        self.assertIn("invalid owner DID", stderr.getvalue())
        self.assertEqual(self.offline.read_bytes(), b"offline-previous")
        self.assertEqual(list(self.dist.glob(".pack-*")), [])


class Preflight(PublishFixture):
    def test_preflight_rejections(self):
        cases = [
            ("old-cli", "supporting app publish"),
            ("no-config", "Configure the CLI target"),
            ("no-zone", "Expected a target Zone domain"),
            ("local-endpoint", "Expected a target Zone domain"),
            ("object-endpoint", "Expected a target Zone domain"),
            ("http-protocol", "Expected a target Zone domain"),
            ("unauthorized", "AUTH_REQUIRED"),
            ("device", "Expected a signed-in user"),
            ("other-session", "Expected a signed-in user"),
        ]
        for case, error in cases:
            with self.subTest(case=case):
                code, output, calls = self.run_main(case=case)
                self.assertNotEqual(code, 0)
                self.assertIn(error, output)
                self.assertNotIn("Published did:", output)
                self.assertNotIn("secret-marker", output)
                self.assertFalse(self.submitted.exists())
                self.assertEqual(self.publish_calls(calls), [])
                self.assertEqual(self.offline.read_bytes(), b"offline-previous")
                self.assertEqual(list(self.dist.glob(".publish-*")), [])
        for zone in ("localhost", "bad host"):
            with self.subTest(zone=zone):
                code, output, calls = self.run_main(argv=["--zone", zone])
                self.assertNotEqual(code, 0)
                self.assertIn("Expected a target Zone domain", output)
                self.assertEqual(self.publish_calls(calls), [])
                self.assertFalse(any("config" in call for call in calls))
        for case, error in [("wrong-zone", "Cannot verify target Zone"), ("offline", "Cannot verify target Zone")]:
            with self.subTest(case=case):
                code, output, calls = self.run_main(
                    case=case,
                    verify=publish_app.PublishError(
                        f"Cannot verify target Zone {self.app['owner']} at https://prod.example.com."
                    ),
                )
                self.assertNotEqual(code, 0)
                self.assertIn(error, output)
                self.assertEqual(self.publish_calls(calls), [])
                self.assertFalse(any("whoami" in call for call in calls))
        with tempfile.TemporaryDirectory() as empty:
            code, output, calls = self.run_main(cli_root=Path(empty))
            self.assertNotEqual(code, 0)
            self.assertIn("Check BUCKYOS_ROOT", output)
            self.assertEqual(calls, [])
            self.assertFalse(self.submitted.exists())

    def test_zone_identity_probe(self):
        owner = "did:bns:wugren"
        responses = {"mode": "ok"}
        received = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                if self.path != "/kapi/control-panel":
                    self.send_response(404)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length))
                received.append(body)
                mode = responses["mode"]
                if mode == "redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://example.invalid/")
                    self.end_headers()
                    return
                value = owner if mode == "ok" else "did:bns:other"
                payload = {"jsonrpc": "2.0", "result": {"zone_did": value}}
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        endpoint = f"http://127.0.0.1:{server.server_address[1]}"
        publish_app.verify_zone(endpoint, owner)
        self.assertEqual(received[0].get("method"), "zone.presentation.get")
        self.assertEqual(received[0].get("params"), {})
        self.assertEqual(len(received[0].get("sys", [])), 1)
        self.assertIsInstance(received[0]["sys"][0], int)
        responses["mode"] = "mismatch"
        with self.assertRaises(publish_app.PublishError):
            publish_app.verify_zone(endpoint, owner)
        responses["mode"] = "redirect"
        with self.assertRaises(publish_app.PublishError):
            publish_app.verify_zone(endpoint, owner)


class FailureClassification(unittest.TestCase):
    def test_classification_matrix(self):
        cases = [
            ({"error": {"code": "OPERATION_FAILED", "message": "Invalid password secret-marker"}},
             "Sign-in for publication failed; nothing was published.", "AUTH_FAILED"),
            ({"error": {"code": "OPERATION_FAILED", "message": "Invalid nonce"}},
             "Sign-in for publication failed; nothing was published.", "AUTH_FAILED"),
            ({"error": {"code": "OPERATION_FAILED", "message": "Login nonce already used"}},
             "Sign-in for publication failed; nothing was published.", "AUTH_FAILED"),
            ({"error": {"code": "AUTH_REQUIRED"}},
             "Sign-in for publication failed; nothing was published.", "AUTH_REQUIRED"),
            ({"error": {"code": "SUDO_REQUIRED"}},
             "Sign-in for publication failed; nothing was published.", "SUDO_REQUIRED"),
            ({"error": {"code": "PIKG_UPLOAD_FAILED"}},
             "Publication was not submitted; nothing was published.", "PIKG_UPLOAD_FAILED"),
            ({"error": {"code": "PIKG_NOT_FOUND"}},
             "Publication was not submitted; nothing was published.", "PIKG_NOT_FOUND"),
            ({"error": {"code": "PIKG_READ_FAILED"}},
             "Publication was not submitted; nothing was published.", "PIKG_READ_FAILED"),
            ({"error": {"code": "PIKG_WRITE_FAILED"}},
             "Publication was not submitted; nothing was published.", "PIKG_WRITE_FAILED"),
            ({"error": {"code": "PIKG_TOO_LARGE"}},
             "Publication was not submitted; nothing was published.", "PIKG_TOO_LARGE"),
            ({"error": {"code": "PIKG_DIGEST_MISMATCH"}},
             "Publication was not submitted; nothing was published.", "PIKG_DIGEST_MISMATCH"),
            ({"error": {"code": "INVALID_PIKG"}},
             "Publication was not submitted; nothing was published.", "INVALID_PIKG"),
            ({"error": {"code": "INVALID_PIKG_SOURCE"}},
             "Publication was not submitted; nothing was published.", "INVALID_PIKG_SOURCE"),
            ({"error": {"code": "PERMISSION_DENIED"}},
             "The Zone refused the publication; nothing was changed.", "PERMISSION_DENIED"),
            ({"error": {"code": "CONFLICT"}},
             "The shelf refused the package as a same-version content conflict", "CONFLICT"),
            ({"error": {"code": "VERSION_CONFLICT"}},
             "The shelf refused the package as a same-version content conflict", "VERSION_CONFLICT"),
            ({"error": {"code": "OPERATION_FAILED", "message": "same_version_different_content: secret-marker"}},
             "The shelf refused the package as a same-version content conflict", "VERSION_CONFLICT"),
            ({"error": {"code": "TIMEOUT"}}, publish_app.UNCONFIRMED, "TIMEOUT"),
            ({"error": {"code": "SERVICE_UNAVAILABLE"}}, publish_app.UNCONFIRMED, "SERVICE_UNAVAILABLE"),
            ({"error": {"code": "UNKNOWN_CODE", "message": "secret-marker"}},
             publish_app.UNCONFIRMED, ""),
            (None, publish_app.UNCONFIRMED, ""),
            ("invalid", publish_app.UNCONFIRMED, ""),
        ]
        for response, expected, hint in cases:
            with self.subTest(response=response):
                classified = publish_app.classify_failure(response)
                message = publish_app.publish_failure(classified)
                self.assertIn(expected, message)
                self.assertEqual(classified["hint"], hint)
                self.assertNotIn("secret-marker", message)
                self.assertNotIn("UNKNOWN_CODE", message)

    def test_invoke_failure_is_single_safe_call(self):
        responses = [
            ({"ok": False, "error": {"code": "OPERATION_FAILED", "message": "Invalid password secret-marker"}},
             "Sign-in for publication failed; nothing was published.", "AUTH_FAILED"),
            ({"ok": False, "error": {"code": "PIKG_UPLOAD_FAILED"}},
             "Publication was not submitted; nothing was published.", "PIKG_UPLOAD_FAILED"),
            ({"ok": False, "error": {"code": "VERSION_CONFLICT"}},
             "The shelf refused the package as a same-version content conflict", "VERSION_CONFLICT"),
            ({"ok": False, "error": {"code": "TIMEOUT"}}, publish_app.UNCONFIRMED, "TIMEOUT"),
            ({"ok": False, "error": {"code": "SERVICE_UNAVAILABLE"}},
             publish_app.UNCONFIRMED, "SERVICE_UNAVAILABLE"),
            ({"ok": False, "error": {"code": "UNKNOWN", "message": "secret-marker"}},
             publish_app.UNCONFIRMED, ""),
            ({"ok": True, "data": {}}, publish_app.UNCONFIRMED, ""),
        ]
        for response, expected, hint in responses:
            with self.subTest(response=response):
                completed = SimpleNamespace(returncode=1, stdout=json.dumps(response), stderr="secret-marker")
                with patch.object(publish_app, "resolve_cli", return_value=Path("buckyos")), \
                     patch.object(publish_app, "_run_cli", return_value=completed) as run:
                    with self.assertRaises(publish_app.PublishError) as caught:
                        publish_app.invoke(["app", "publish", "fixture.pikg"], publish_app.publish_failure)
                self.assertEqual(run.call_count, 1)
                text = str(caught.exception)
                self.assertIn(expected, text)
                if hint:
                    self.assertIn(hint, text)
                self.assertNotIn("secret-marker", text)
        for stdout, code in [("secret-marker", 0), ("", 1), ("[]", 0)]:
            completed = SimpleNamespace(returncode=code, stdout=stdout, stderr="")
            with patch.object(publish_app, "resolve_cli", return_value=Path("buckyos")), \
                 patch.object(publish_app, "_run_cli", return_value=completed) as run:
                with self.assertRaises(publish_app.PublishError) as caught:
                    publish_app.invoke(["app", "publish", "fixture.pikg"], publish_app.publish_failure)
            self.assertEqual(run.call_count, 1)
            self.assertIn(publish_app.UNCONFIRMED, str(caught.exception))
            self.assertNotIn("secret-marker", str(caught.exception))
        with patch.object(publish_app, "resolve_cli", return_value=Path("buckyos")), \
             patch.object(publish_app, "_run_cli", side_effect=OSError("missing")):
            with self.assertRaises(publish_app.PublishError) as caught:
                publish_app.invoke(["app", "publish", "fixture.pikg"], publish_app.publish_failure)
        self.assertIn(publish_app.UNCONFIRMED, str(caught.exception))


class PartialPublication(PublishFixture):
    def test_partial_and_unconfirmed_did(self):
        cases = [
            ("unsigned", "write_failed"),
            ("wrong-did", "write_failed"),
            ("no-did", "unconfirmed"),
            ("unknown-reason", "unconfirmed"),
            ("object-reason", "unconfirmed"),
        ]
        for case, reason in cases:
            with self.subTest(case=case):
                code, output, calls = self.run_main(case=case)
                self.assertNotEqual(code, 0)
                self.assertIn(
                    "Package is on the shelf, but App DID publication failed or could not be verified: " + reason,
                    output,
                )
                self.assertNotIn("Published did:", output)
                self.assertNotIn("secret-marker", output)
                self.assertEqual(len(self.publish_calls(calls)), 1)
                self.assertEqual(self.submitted.read_bytes(), self.payload)
                self.assertEqual(self.offline.read_bytes(), b"offline-previous")
                self.assertEqual(list(self.dist.glob(".publish-*")), [])

    def test_receipt_mismatch_and_missing(self):
        for case in ("bad-version", "bad-digest", "bad-doc", "no-entry", "entry-list"):
            with self.subTest(case=case):
                code, output, calls = self.run_main(case=case)
                self.assertNotEqual(code, 0)
                self.assertIn(publish_app.UNCONFIRMED, output)
                self.assertNotIn("Published did:", output)
                self.assertNotIn("secret-marker", output)
                self.assertEqual(len(self.publish_calls(calls)), 1)
                self.assertEqual(self.submitted.read_bytes(), self.payload)
                self.assertEqual(self.offline.read_bytes(), b"offline-previous")
                self.assertEqual(list(self.dist.glob(".publish-*")), [])


class Documentation(unittest.TestCase):
    def test_docs(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        docs = (ROOT / "docs/modules/ssh-agent.md").read_text(encoding="utf-8")
        for text in (readme, docs):
            self.assertIn("python scripts/pack_app.py", text)
            self.assertIn("python scripts/publish_app.py", text)
            self.assertIn("python scripts/publish_app.py --zone zone.example.com", text)
            self.assertIn("dist/skv-agent-0.1.0.pikg", text)
            self.assertIn("BuckyOS CLI", text)
            self.assertIn("再次输入用户名和密码", text)
            self.assertIn("不自动重试", text)
            self.assertIn("货架", text)
            self.assertNotIn("production Profile", text)
            self.assertNotIn("production profile", text)
        self.assertIn("只有一套配置", docs)
        self.assertIn("不区分开发或正式渠道", readme)
        self.assertIn("python scripts/package.py --pikg --output skv-agent-0.1.0.pikg", docs)
        self.assertIn('--pikg "$PUBLISHER_DID"', docs)
        self.assertIn("app publish <pikg>", docs)
        self.assertIn("BUCKYOS_ROOT", docs)
        self.assertIn("Node.js 24", docs)


class Contract(unittest.TestCase):
    def test_scripts_compile_and_expose_commands(self):
        for name in ("package.py", "pack_app.py", "publish_app.py"):
            py_compile.compile(str(ROOT / "scripts" / name), doraise=True)
        app, project = pack_app.load_metadata()
        self.assertEqual(app["did"], "did:bns:skv-agent.wugren")
        self.assertEqual(project["pikg_file"], f"{app['name']}-{app['version']}.pikg")
        for script, flags in [("pack_app.py", []), ("publish_app.py", ["--zone"])]:
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / script), "--help"],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for flag in flags:
                self.assertIn(flag, result.stdout)


if __name__ == "__main__":
    unittest.main()

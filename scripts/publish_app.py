"""Package and publish the skv-agent BuckyOS App through the installed CLI."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

try:
    from . import pack_app
except ImportError:
    import pack_app


WINDOWS = os.name == "nt"
ROOT = Path(__file__).resolve().parents[1]
DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE,
)
SAFE_ARG = re.compile(r"^[a-zA-Z0-9._:/\\-]+$")
SAFE_CODES = {
    "PROFILE_NOT_FOUND", "AUTH_REQUIRED", "PERMISSION_DENIED", "SUDO_REQUIRED",
    "SERVICE_UNAVAILABLE", "INVALID_PACKAGE", "CONFLICT", "VERSION_CONFLICT",
}
PRE_SUBMIT_CODES = {
    "PIKG_NOT_FOUND", "PIKG_READ_FAILED", "PIKG_UPLOAD_FAILED", "PIKG_WRITE_FAILED",
    "PIKG_TOO_LARGE", "PIKG_DIGEST_MISMATCH", "INVALID_PIKG", "INVALID_PIKG_SOURCE",
}
AUTH_REFUSALS = ("Invalid password", "Invalid nonce", "Login nonce already used")
KNOWN_DID_REASONS = {
    "not_in_zone", "owner_mismatch", "older_than_published", "conflicts_with_published",
    "exp_not_standard", "signer_unavailable", "write_failed",
}
UNCONFIRMED = (
    "Publication failed or unconfirmed. Check the shelf for version conflicts "
    "or partial changes before retrying."
)
INVALID_PACKAGE = "Invalid package or unexpected App DID, owner or version."
INVALID_TARGET = "Expected a target Zone domain with a matching HTTPS endpoint."


class PublishError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def resolve_cli():
    root = os.environ.get("BUCKYOS_ROOT") or ("C:\\buckyos" if WINDOWS else "/opt/buckyos")
    return Path(root) / "bin" / ("buckyos.cmd" if WINDOWS else "buckyos")


def _run_cli(cli, params):
    stderr = None if sys.stderr.isatty() else subprocess.DEVNULL
    if WINDOWS:
        if re.search(r'[%"!\r\n]', str(cli)) or any(not SAFE_ARG.fullmatch(arg) for arg in params):
            raise PublishError("Unsafe BuckyOS command path or argument.")
        comspec = os.environ.get("COMSPEC") or "cmd.exe"
        command = f'"{comspec}" /d /s /c ""{cli}" {" ".join(params)}"'
        return subprocess.run(
            command, cwd=ROOT, stdin=None, stdout=subprocess.PIPE, stderr=stderr,
            text=True, encoding="utf-8", errors="replace",
        )
    return subprocess.run(
        [str(cli), *params], cwd=ROOT, stdin=None, stdout=subprocess.PIPE, stderr=stderr,
        text=True, encoding="utf-8", errors="replace",
    )


def classify_failure(response):
    error = response.get("error") if isinstance(response, dict) else None
    if not isinstance(error, dict):
        error = {}
    code = error.get("code") if isinstance(error.get("code"), str) else ""
    message = error.get("message") if isinstance(error.get("message"), str) else ""
    if any(reason in message for reason in AUTH_REFUSALS):
        return {"kind": "auth", "hint": "AUTH_FAILED"}
    if code in {"AUTH_REQUIRED", "SUDO_REQUIRED"}:
        return {"kind": "auth", "hint": code}
    if code in PRE_SUBMIT_CODES:
        return {"kind": "not-submitted", "hint": code}
    if code in {"PERMISSION_DENIED", "CONFLICT", "VERSION_CONFLICT"} or "same_version_different_content" in message:
        hint = code if code in {"PERMISSION_DENIED", "CONFLICT"} else "VERSION_CONFLICT"
        return {"kind": "rejected", "hint": hint}
    if code in SAFE_CODES or code == "TIMEOUT":
        return {"kind": "unknown", "hint": code}
    return {"kind": "unknown", "hint": ""}


def publish_failure(classified):
    kind = classified.get("kind")
    hint = classified.get("hint")
    if kind == "auth":
        return "Sign-in for publication failed; nothing was published."
    if kind == "not-submitted":
        return "Publication was not submitted; nothing was published."
    if kind == "rejected":
        if hint == "PERMISSION_DENIED":
            return "The Zone refused the publication; nothing was changed."
        return (
            "The shelf refused the package as a same-version content conflict; nothing was changed. "
            "Publish a new version or unpublish it first."
        )
    return UNCONFIRMED


def invoke(args, failure):
    cli = resolve_cli()
    params = ["--output", "json", *args]
    try:
        completed = _run_cli(cli, params)
    except OSError:
        completed = None
    response = None
    if completed is not None:
        try:
            parsed = json.loads(completed.stdout)
        except (TypeError, ValueError):
            parsed = None
        if isinstance(parsed, dict):
            response = parsed
    if (completed is None or completed.returncode != 0 or response is None
            or response.get("ok") is not True or not response.get("data")):
        classified = classify_failure(response)
        message = failure(classified) if callable(failure) else failure
        hint = classified.get("hint")
        raise PublishError(message + (f" {hint}" if hint else ""))
    return response["data"]


def validate_package(info, app):
    packed = info.get("app") if isinstance(info, dict) else None
    digest = info.get("pikg_digest") if isinstance(info, dict) else None
    if (not isinstance(info, dict) or info.get("valid") is not True
            or not isinstance(packed, dict)
            or packed.get("name") != app.get("name")
            or packed.get("owner") != app.get("owner")
            or packed.get("did") != app.get("did")
            or packed.get("version") != app.get("version")
            or not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest)
            or not packed.get("app_doc_object_id")):
        raise PublishError(INVALID_PACKAGE)


def target(zone):
    if zone is not None:
        if not isinstance(zone, str) or not DOMAIN.fullmatch(zone):
            raise PublishError(INVALID_TARGET)
        endpoint = "https://" + zone
        return zone, endpoint, ["--zone", zone, "--endpoint", endpoint]
    data = invoke(["config", "check", "--effective"], "Configure the CLI target or pass --zone <domain>.")
    effective = data.get("effective") if isinstance(data, dict) else None
    if not isinstance(effective, dict):
        raise PublishError(INVALID_TARGET)
    zone = effective.get("zone")
    endpoint = effective.get("endpoint")
    protocol = effective.get("default_protocol")
    if not isinstance(zone, str) or not DOMAIN.fullmatch(zone):
        raise PublishError(INVALID_TARGET)
    if endpoint is not None and endpoint not in ("https://" + zone, "https://" + zone + "/"):
        raise PublishError(INVALID_TARGET)
    if protocol is not None and protocol != "https://":
        raise PublishError(INVALID_TARGET)
    endpoint = "https://" + zone
    return zone, endpoint, ["--zone", zone, "--endpoint", endpoint]


def verify_zone(endpoint, owner):
    request = urllib.request.Request(
        endpoint + "/kapi/control-panel",
        data=json.dumps({
            "method": "zone.presentation.get",
            "params": {},
            "sys": [int(time.time() * 1000)],
        }).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        opener = urllib.request.build_opener(_NoRedirect)
        with opener.open(request, timeout=10) as response:
            body = json.loads(response.read().decode("utf-8"))
            result = body.get("result") if isinstance(body, dict) else None
            if (200 <= getattr(response, "status", 0) < 300
                    and isinstance(body, dict) and not body.get("error")
                    and isinstance(result, dict) and result.get("zone_did") == owner):
                return
    except Exception:
        pass
    raise PublishError(f"Cannot verify target Zone {owner} at {endpoint}.")


def publish(package, app, zone):
    spec = invoke(
        ["command", "describe", "app", "publish"],
        "Check BUCKYOS_ROOT and the installed BuckyOS CLI.",
    )
    if not isinstance(spec, dict) or spec.get("syntax") != "buckyos app publish <pikg>":
        raise PublishError("Install a BuckyOS CLI supporting app publish <pikg>.")
    path = Path(os.path.relpath(package, ROOT)).as_posix()
    info = invoke(["pikg", "info", path], "Cannot inspect the newly built PIKG.")
    validate_package(info, app)
    zone_name, endpoint, flags = target(zone)
    verify_zone(endpoint, app["owner"])
    user = invoke([*flags, "auth", "whoami"], "Cannot authenticate with the target Zone.")
    if (not isinstance(user, dict) or user.get("zone") != zone_name
            or user.get("principal_kind") != "user" or not user.get("principal")):
        raise PublishError("Expected a signed-in user on the target Zone.")
    digest = info["pikg_digest"]
    print(f"Publishing {app['did']} v{app['version']} to {endpoint} ({digest})")
    print(
        "Sign in again when prompted; the CLI signs in separately to publish "
        "and may ask to confirm with your password."
    )
    result = invoke([*flags, "app", "publish", path], publish_failure)
    if not isinstance(result, dict):
        raise PublishError(UNCONFIRMED)
    entry = result.get("entry")
    if (not isinstance(entry, dict) or entry.get("version") != app["version"]
            or entry.get("pikg_digest") != digest
            or entry.get("app_doc_object_id") != info["app"]["app_doc_object_id"]):
        raise PublishError(UNCONFIRMED)
    did = result.get("did")
    if not isinstance(did, dict) or did.get("published") is not True or did.get("app_did") != app["did"]:
        reason = did.get("reason") if isinstance(did, dict) else None
        reason = reason if isinstance(reason, str) and reason in KNOWN_DID_REASONS else "unconfirmed"
        raise PublishError(
            "Package is on the shelf, but App DID publication failed or could not be verified: " + reason
        )
    print(f"Published {app['did']} v{entry['version']} and verified App DID publication.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zone", metavar="DOMAIN", help="target Zone domain; defaults to the CLI effective configuration")
    args = parser.parse_args(argv)
    work = None
    try:
        app, project = pack_app.load_metadata()
        pack_app.DIST.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix=".publish-", dir=pack_app.DIST))
        package = work / project["pikg_file"]
        pack_app.build_package(app, project, package)
        publish(package, app, args.zone)
        return 0
    except (AttributeError, OSError, TypeError, pack_app.PackError, PublishError,
            subprocess.SubprocessError) as error:
        print(f"publish_app: {error}", file=sys.stderr)
        return 1
    finally:
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

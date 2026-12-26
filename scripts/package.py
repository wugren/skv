"""Build the browser package before compiling the server that embeds it."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

try:
    from . import pikg_image
except ImportError:
    import pikg_image


SCRIPTS = Path(__file__).resolve().parent
SRC = SCRIPTS.parent / "src"
CLIENT = SRC / "tls-wasm"
DEST = SRC / "skv-server" / "console" / "wasm"
ASSETS = ("secure-channel.js", "tls.js", "tls_bg.wasm")


def install_tools(directory):
    for name in ("package.json", "package-lock.json"):
        shutil.copyfile(SCRIPTS / name, directory / name)
    npm = "npm.cmd" if os.name == "nt" else "npm"
    subprocess.run([npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
                   cwd=directory, check=True)


def bundle_sdk():
    target = DEST / "buckyos.js"
    target.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(dir=DEST) as temp:
        directory = Path(temp)
        install_tools(directory)
        subprocess.run(
            ["node", "node_modules/esbuild/bin/esbuild", "--bundle", "--platform=browser",
             "--format=esm", "--minify", "--legal-comments=inline", "--outfile=buckyos.js"],
            input=(b'export { buckyos, BuckyOSSDK, parseSessionTokenClaims } from "buckyos";'
                   b'export { AppFrameClient } from "buckyos/app-frame";'),
            check=True, cwd=directory,
        )
        (directory / "buckyos.js").replace(target)


def pack_image(owner, output, *, announce=True):
    template = SCRIPTS.parent / "dapp_meta"
    app = json.loads((template / "app.json").read_text("utf-8"))
    if owner is None:
        owner = app["owner"]
    if (not re.fullmatch(r"did:bns:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", owner)
            or owner == "did:bns:example"):
        raise ValueError("provide a one-label BNS owner DID, not the template owner")
    if output.suffix != ".pikg" or output.exists():
        raise ValueError("choose a new .pikg file")

    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        meta = directory / "dapp_meta"
        meta.mkdir()
        project = json.loads((template / "pikg.json").read_text("utf-8"))
        app["owner"] = app["author"] = owner
        app["did"] = f"did:bns:{app['name']}.{owner.removeprefix('did:bns:')}"
        (meta / "app.json").write_text(json.dumps(app), encoding="utf-8")
        (meta / "pikg.json").write_text(json.dumps(project), encoding="utf-8")
        image = project["sub_pkgs"]["amd64_docker_image"]["source"]["image"]

        def image_repository(reference):
            repo = reference.split("@", 1)[0]
            slash = repo.rfind("/")
            colon = repo.rfind(":")
            return repo[:colon] if colon > slash else repo

        def inspect_image():
            [details] = json.loads(subprocess.check_output(
                ["docker", "image", "inspect", image], stderr=subprocess.DEVNULL))
            if (details["Os"], details["Architecture"]) != ("linux", "amd64"):
                raise ValueError("expected the existing linux/amd64 image")
            return details

        def image_id():
            return inspect_image()["Id"]

        def pulled_image_id():
            completed = subprocess.run(
                ["docker", "pull", "--platform", "linux/amd64", image],
                stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
            )
            if completed.returncode:
                raise ValueError(f"cannot pull Docker image {image}")
            digests = re.findall(
                r"^Digest:\s+(sha256:[0-9a-f]{64})\s*$", completed.stdout or "", re.MULTILINE
            )
            if len(digests) != 1:
                raise ValueError(f"cannot verify remote Docker image tag {image}")
            details = inspect_image()
            expected = f"{image_repository(image)}@{digests[0]}"
            if expected not in (details.get("RepoDigests") or []):
                raise ValueError(f"pulled Docker image does not match remote tag {image}")
            return details["Id"]

        def pikg(action, path):
            command = ["node", "node_modules/buckyos/cli/launcher.mjs", "--non-interactive",
                       "pikg", action, path]
            completed = subprocess.run(command, cwd=directory, stdout=subprocess.PIPE)
            result = json.loads(completed.stdout)
            if completed.returncode or result.get("ok") is not True:
                code = (result.get("error") or {}).get("code") if isinstance(result.get("error"), dict) else None
                if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(code or "")):
                    code = f"exit {completed.returncode}"
                raise ValueError(f"PIKG {action} failed ({code})")
            return result["data"]

        digest = pulled_image_id()
        install_tools(directory)
        build = pikg("build", meta)
        pack = pikg("pack", build["dist_dir"])
        if pack["validation"] != "passed":
            raise ValueError("PIKG verification failed or Docker tag changed while packaging")
        package = directory / pack["pikg_path"]
        pikg_image.normalize_pikg(package)
        info = pikg("info", pack["pikg_path"])
        pikg_digest = "sha256:" + hashlib.sha256(package.read_bytes()).hexdigest()
        if info["valid"] is not True or image_id() != digest:
            raise ValueError("PIKG verification failed or Docker tag changed while packaging")
        with package.open("rb") as source, output.open("xb") as target:
            shutil.copyfileobj(source, target)
        if announce:
            print(app["did"], app["version"], digest, pikg_digest, output)
        return {"image_id": digest, "pikg_digest": pikg_digest}


def package():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets-only", action="store_true", help="skip the native build")
    parser.add_argument("--debug", action="store_true", help="use the debug server profile")
    parser.add_argument("--buckyos-web", action="store_true", help="include the BuckyOS SDK")
    parser.add_argument("--sdk-only", action="store_true", help="only bundle the browser SDK")
    parser.add_argument("--pikg", metavar="OWNER_DID", nargs="?", default=argparse.SUPPRESS,
                        help="package the existing linux/amd64 image (default owner from app.json)")
    parser.add_argument("--output", type=Path, help="new .pikg file for --pikg")
    args = parser.parse_args()
    if hasattr(args, "pikg"):
        if not args.output or args.sdk_only or args.buckyos_web or args.assets_only or args.debug:
            parser.error("use --pikg [OWNER_DID] --output FILE.pikg without build options")
        pack_image(args.pikg, args.output)
        return
    if args.output:
        parser.error("--output requires --pikg")

    DEST.mkdir(exist_ok=True)
    if DEST.is_symlink() or DEST.resolve() != DEST:
        raise ValueError("unexpected asset directory link")
    if args.sdk_only:
        bundle_sdk()
        return
    # Invalidate any previous embed inputs before attempting the new build.
    # A failed build or copy must also prevent a later direct Cargo build.
    for name in ASSETS:
        (DEST / name).unlink(missing_ok=True)
    result = subprocess.run([sys.executable, CLIENT / "build.py"])
    if result.returncode:
        sys.exit(result.returncode)
    try:
        for name in ASSETS:
            shutil.copyfile(CLIENT / "pkg" / name, DEST / name)
    except OSError:
        for name in ASSETS:
            (DEST / name).unlink(missing_ok=True)
        raise

    if args.buckyos_web:
        bundle_sdk()
    if not args.assets_only:
        command = ["cargo", "build", "--locked", "-p", "skv-server"]
        if args.buckyos_web:
            command += ["--features", "buckyos-web"]
        if not args.debug:
            command.append("--release")
        subprocess.run(command, cwd=SRC, check=True)


if __name__ == "__main__":
    package()

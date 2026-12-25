"""Package the skv-agent PIKG from the single dapp_meta configuration."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

try:
    from . import package as packaging
except ImportError:
    import package as packaging


ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
OWNER = re.compile(r"^did:bns:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class PackError(Exception):
    pass


def _read_json(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PackError(f"cannot read {path.name}") from error
    if not isinstance(value, dict):
        raise PackError(f"invalid {path.name}")
    return value


def load_metadata(root=ROOT):
    meta = root / "dapp_meta"
    app = _read_json(meta / "app.json")
    project = _read_json(meta / "pikg.json")
    name = app.get("name")
    version = app.get("version")
    owner = app.get("owner")
    if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
        raise PackError("invalid app name or version in dapp_meta/app.json")
    if not isinstance(owner, str) or not OWNER.fullmatch(owner) or owner == "did:bns:example":
        raise PackError("invalid owner DID in dapp_meta/app.json")
    did = f"did:bns:{name}.{owner.removeprefix('did:bns:')}"
    if app.get("did") != did:
        raise PackError("app DID does not match name and owner in dapp_meta/app.json")
    sub_pkgs = project.get("sub_pkgs")
    image_spec = sub_pkgs.get("amd64_docker_image") if isinstance(sub_pkgs, dict) else None
    source = image_spec.get("source") if isinstance(image_spec, dict) else None
    image = source.get("image") if isinstance(source, dict) else None
    if not isinstance(image, str) or not image:
        raise PackError("invalid amd64_docker_image source in dapp_meta/pikg.json")
    filename = project.get("pikg_file")
    if (not isinstance(filename, str) or not filename
            or "/" in filename or "\\" in filename or filename != f"{name}-{version}.pikg"):
        raise PackError("pikg_file does not match app name and version in dapp_meta/pikg.json")
    expected = dict(app)
    expected["owner"] = owner
    expected["author"] = owner
    expected["did"] = did
    return expected, project


def build_package(app, project, output):
    output = Path(output)
    if output.suffix != ".pikg" or output.exists():
        raise PackError("choose a new .pikg output path")
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        result = packaging.pack_image(app["owner"], output, announce=False)
    except (AttributeError, KeyError, OSError, subprocess.SubprocessError, TypeError, ValueError) as error:
        raise PackError(str(error)) from error
    if not output.is_file():
        raise PackError("packaging did not produce the expected PIKG file")
    return result


def pack_offline():
    app, project = load_metadata()
    DIST.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=".pack-", dir=DIST))
    destination = DIST / project["pikg_file"]
    try:
        output = work / project["pikg_file"]
        result = build_package(app, project, output)
        os.replace(output, destination)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(app["did"], app["version"], result["image_id"], result["pikg_digest"],
          destination.relative_to(ROOT).as_posix())
    return destination


def main(argv=None):
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    try:
        pack_offline()
    except (AttributeError, OSError, PackError, TypeError) as error:
        print(f"pack_app: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

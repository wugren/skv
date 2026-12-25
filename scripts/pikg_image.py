"""Normalize the Docker image layout and digest inside a BuckyOS PIKG package."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import tarfile
import tempfile
import zipfile
import zlib


APPDOC_ENTRY = "APPDOC.json"
APPDOC_SIGNATURE_ENTRY = "APPDOC.jwt"
PACKAGE_META_ENTRY = "PACKAGE_META.json"
OCI_LAYOUT_ENTRY = "oci-layout"
OCI_INDEX_ENTRY = "index.json"
ARCHIVE_MANIFEST_ENTRY = "manifest.json"
OCI_LAYOUT_VERSION = "1.0.0"
_DIGEST = re.compile(r"^sha256:([0-9a-fA-F]{64})$")
_CONFIG_FILE_DIGEST = re.compile(r"^[0-9a-fA-F]{64}$")
_MANIFEST_MEDIA_TYPE = "application/vnd.docker.distribution.manifest.v2+json"
_CONFIG_MEDIA_TYPE = "application/vnd.docker.container.image.v1+json"
_LAYER_MEDIA_TYPE = "application/vnd.docker.image.rootfs.diff.tar.gzip"
_PARSE_ERRORS = (
    OSError, EOFError, RuntimeError, ValueError, tarfile.TarError,
    zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error,
)
_METADATA_ERRORS = (KeyError,) + _PARSE_ERRORS


class PikgImageError(ValueError):
    pass


def _fail(message):
    raise PikgImageError(f"PIKG image layout: {message}")


def _sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _json_bytes(value, *, sort_keys=False):
    try:
        return json.dumps(
            value, ensure_ascii=False, sort_keys=sort_keys, separators=(",", ":")
        ).encode("utf-8")
    except _PARSE_ERRORS as error:
        _fail(f"invalid JSON metadata: {error}")


def _canonical_json(value):
    return _json_bytes(value, sort_keys=True)


def _appdoc_object_id(appdoc):
    return "appdoc:" + _sha256_hex(_canonical_json(appdoc))


def _package_object_id(package_meta):
    return "pkg:" + _sha256_hex(_canonical_json(package_meta))


def _varint(value):
    if not isinstance(value, int) or value < 0:
        _fail("invalid payload size")
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value //= 128
    out.append(value & 0x7F)
    return bytes(out)


def _mix256_id(size, sha256_hex):
    return "mix256:" + (_varint(size) + bytes.fromhex(sha256_hex)).hex()


def _canonical_digest(value, label):
    if not isinstance(value, str):
        _fail(f"{label} is not a sha256 digest")
    match = _DIGEST.fullmatch(value.strip())
    if not match:
        _fail(f"{label} is not a sha256 digest")
    return "sha256:" + match.group(1).lower()


def _safe_relative(name, label):
    if not isinstance(name, str) or not name or "\\" in name:
        _fail(f"invalid {label}")
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "." in path.parts:
        _fail(f"invalid {label}: {name}")
    return path.as_posix()


def _safe_tar_name(name):
    if not isinstance(name, str) or not name or "\\" in name:
        _fail("invalid tar entry name")
    while name.startswith("./"):
        name = name[2:]
    path = PurePosixPath(name)
    if not name or path.is_absolute() or ".." in path.parts or "." in path.parts:
        _fail(f"invalid tar entry name: {name!r}")
    return path.as_posix()


def _config_digest_from_path(config_path):
    name = PurePosixPath(config_path).name
    if name.endswith(".json"):
        name = name[:-5]
    if not _CONFIG_FILE_DIGEST.fullmatch(name):
        _fail(f"invalid Docker config path `{config_path}`")
    return "sha256:" + name.lower()


def _read_zip(path):
    try:
        archive = zipfile.ZipFile(path)
    except _PARSE_ERRORS as error:
        _fail(f"cannot open PIKG archive: {error}")
    with archive:
        try:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            if len(names) != len(set(names)):
                _fail("PIKG archive contains duplicate entries")
            entries = {}
            for info in infos:
                if info.is_dir():
                    continue
                if info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
                    _fail(f"unsupported ZIP compression method for {info.filename}")
                entries[info.filename] = archive.read(info)
        except PikgImageError:
            raise
        except _PARSE_ERRORS as error:
            _fail(f"cannot read PIKG archive: {error}")
        return infos, entries, archive.comment


def _read_image_files(payload):
    try:
        archive = tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz")
    except _PARSE_ERRORS as error:
        _fail(f"payload is not a valid tar.gz: {error}")
    files = {}
    try:
        with archive:
            for member in archive.getmembers():
                if not member.isfile():
                    continue
                name = _safe_tar_name(member.name)
                if name in files:
                    _fail(f"duplicate image layout entry: {name}")
                data = archive.extractfile(member)
                if data is None:
                    _fail(f"cannot read image layout entry: {name}")
                files[name] = data.read()
    except PikgImageError:
        raise
    except _PARSE_ERRORS as error:
        _fail(f"cannot read image payload: {error}")
    return files


def _require_file(files, name, label):
    data = files.get(name)
    if data is None:
        _fail(f"missing {label}: {name}")
    return data


def _parse_archive_manifest(files):
    raw = _require_file(files, ARCHIVE_MANIFEST_ENTRY, "Docker archive manifest")
    try:
        manifest = json.loads(raw)
    except _PARSE_ERRORS as error:
        _fail(f"invalid Docker archive manifest: {error}")
    if not isinstance(manifest, list) or len(manifest) != 1 or not isinstance(manifest[0], dict):
        _fail("Docker archive manifest must describe exactly one image")
    entry = manifest[0]
    config_path = _safe_relative(entry.get("Config"), "Docker config path")
    layers = entry.get("Layers")
    if not isinstance(layers, list) or not layers:
        _fail("Docker archive manifest has no image layers")
    layer_paths = [_safe_relative(layer, "Docker layer path") for layer in layers]
    repo_tags = entry.get("RepoTags")
    if repo_tags is not None:
        if not isinstance(repo_tags, list):
            _fail("invalid RepoTags in Docker archive manifest")
        for tag in repo_tags:
            if not isinstance(tag, str) or not tag.strip():
                _fail("invalid RepoTags in Docker archive manifest")
            try:
                tag.encode("utf-8")
            except UnicodeEncodeError:
                _fail("invalid RepoTags in Docker archive manifest")
    return config_path, layer_paths, repo_tags


def _validate_config(config_bytes, config_digest):
    if "sha256:" + _sha256_hex(config_bytes) != config_digest:
        _fail("Docker config content does not match its digest")
    try:
        config = json.loads(config_bytes.decode("utf-8"))
    except _PARSE_ERRORS as error:
        _fail(f"invalid Docker config JSON: {error}")
    if not isinstance(config, dict):
        _fail("Docker config must be a JSON object")
    return config


def _validate_oci_layout(files, config_digest, config_bytes, layer_paths):
    layout_raw = _require_file(files, OCI_LAYOUT_ENTRY, "OCI layout marker")
    try:
        layout = json.loads(layout_raw)
    except _PARSE_ERRORS as error:
        _fail(f"invalid oci-layout: {error}")
    if not isinstance(layout, dict) or layout.get("imageLayoutVersion") != OCI_LAYOUT_VERSION:
        _fail("unsupported oci-layout version")
    index_raw = _require_file(files, OCI_INDEX_ENTRY, "OCI index")
    try:
        index = json.loads(index_raw)
    except _PARSE_ERRORS as error:
        _fail(f"invalid index.json: {error}")
    if not isinstance(index, dict) or index.get("schemaVersion") != 2:
        _fail("invalid OCI index schema")
    manifests = index.get("manifests")
    if not isinstance(manifests, list) or len(manifests) != 1 or not isinstance(manifests[0], dict):
        _fail("OCI index must describe exactly one image manifest")
    descriptor = manifests[0]
    manifest_digest = _canonical_digest(descriptor.get("digest"), "OCI manifest digest")
    manifest_hex = manifest_digest.removeprefix("sha256:")
    manifest_bytes = _require_file(files, f"blobs/sha256/{manifest_hex}", "OCI image manifest")
    if "sha256:" + _sha256_hex(manifest_bytes) != manifest_digest:
        _fail("OCI image manifest digest mismatch")
    if "size" in descriptor and descriptor["size"] != len(manifest_bytes):
        _fail("OCI image manifest size mismatch")
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except _PARSE_ERRORS as error:
        _fail(f"invalid OCI image manifest: {error}")
    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != 2:
        _fail("invalid OCI image manifest schema")
    config_descriptor = manifest.get("config")
    if not isinstance(config_descriptor, dict):
        _fail("OCI image manifest has no config descriptor")
    oci_config_digest = _canonical_digest(config_descriptor.get("digest"), "OCI config digest")
    if oci_config_digest != config_digest:
        _fail(f"Docker config digest {config_digest} does not match OCI config digest {oci_config_digest}")
    if "size" in config_descriptor and config_descriptor["size"] != len(config_bytes):
        _fail("OCI config size mismatch")
    config_path = f"blobs/sha256/{config_digest.removeprefix('sha256:')}"
    if _require_file(files, config_path, "OCI config blob") != config_bytes:
        _fail("OCI config blob does not match the Docker config")
    layers = manifest.get("layers")
    if not isinstance(layers, list) or not layers:
        _fail("OCI image manifest has no layers")
    expected_layer_paths = []
    for index, layer in enumerate(layers):
        if not isinstance(layer, dict):
            _fail(f"invalid OCI layer descriptor #{index}")
        layer_digest = _canonical_digest(layer.get("digest"), f"OCI layer digest #{index}")
        layer_path = f"blobs/sha256/{layer_digest.removeprefix('sha256:')}"
        expected_layer_paths.append(layer_path)
        layer_bytes = _require_file(files, layer_path, f"OCI layer blob #{index}")
        if "sha256:" + _sha256_hex(layer_bytes) != layer_digest:
            _fail(f"OCI layer digest mismatch: {layer_digest}")
        if "size" in layer and layer["size"] != len(layer_bytes):
            _fail(f"OCI layer size mismatch: {layer_digest}")
    if layer_paths != expected_layer_paths:
        _fail("Docker archive layers do not match OCI image manifest")


def _build_tar_gz(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name in ("blobs", "blobs/sha256"):
            directory = tarfile.TarInfo(name)
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            directory.mtime = 0
            archive.addfile(directory)
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            archive.addfile(info, io.BytesIO(data))
    return gzip.compress(buffer.getvalue(), compresslevel=6, mtime=0)


def _convert_legacy_layout(files, config_digest, config_bytes, config, layer_paths, repo_tags):
    rootfs = config.get("rootfs")
    diff_ids = rootfs.get("diff_ids") if isinstance(rootfs, dict) else None
    if not isinstance(diff_ids, list) or len(diff_ids) != len(layer_paths):
        _fail("Docker config rootfs.diff_ids does not match image layers")
    expected_diff_ids = [
        _canonical_digest(value, f"rootfs.diff_ids[{index}]") for index, value in enumerate(diff_ids)
    ]
    blobs = {}
    layer_digests = []
    for index, layer_path in enumerate(layer_paths):
        raw = _require_file(files, layer_path, f"Docker layer #{index}")
        if raw[:2] == b"\x1f\x8b":
            try:
                layer_tar = gzip.decompress(raw)
            except _PARSE_ERRORS as error:
                _fail(f"invalid gzip Docker layer #{index}: {error}")
            compressed = raw
        else:
            layer_tar = raw
            compressed = gzip.compress(layer_tar, compresslevel=6, mtime=0)
        if "sha256:" + _sha256_hex(layer_tar) != expected_diff_ids[index]:
            _fail(f"Docker layer #{index} does not match rootfs.diff_ids")
        layer_digest = "sha256:" + _sha256_hex(compressed)
        layer_digests.append(layer_digest)
        blobs[layer_digest.removeprefix("sha256:")] = compressed
    config_hex = config_digest.removeprefix("sha256:")
    blobs[config_hex] = config_bytes
    oci_manifest = {
        "schemaVersion": 2,
        "mediaType": _MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": _CONFIG_MEDIA_TYPE,
            "size": len(config_bytes),
            "digest": config_digest,
        },
        "layers": [
            {
                "mediaType": _LAYER_MEDIA_TYPE,
                "size": len(blobs[digest.removeprefix("sha256:")]),
                "digest": digest,
            }
            for digest in layer_digests
        ],
    }
    manifest_bytes = _json_bytes(oci_manifest)
    manifest_digest = "sha256:" + _sha256_hex(manifest_bytes)
    blobs[manifest_digest.removeprefix("sha256:")] = manifest_bytes
    index_bytes = _json_bytes(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": _MANIFEST_MEDIA_TYPE,
                    "digest": manifest_digest,
                    "size": len(manifest_bytes),
                }
            ],
        }
    )
    layout_bytes = _json_bytes({"imageLayoutVersion": OCI_LAYOUT_VERSION})
    archive_manifest = [
        {
            "Config": f"blobs/sha256/{config_hex}",
            "RepoTags": repo_tags,
            "Layers": [f"blobs/sha256/{digest.removeprefix('sha256:')}" for digest in layer_digests],
        }
    ]
    manifest_json_bytes = _json_bytes(archive_manifest)
    archive_files = [(f"blobs/sha256/{name}", data) for name, data in blobs.items()]
    archive_files.extend(
        [
            (OCI_INDEX_ENTRY, index_bytes),
            (ARCHIVE_MANIFEST_ENTRY, manifest_json_bytes),
            (OCI_LAYOUT_ENTRY, layout_bytes),
        ]
    )
    return _build_tar_gz(archive_files)


def _normalize_payload(payload):
    files = _read_image_files(payload)
    config_path, layer_paths, repo_tags = _parse_archive_manifest(files)
    config_digest = _config_digest_from_path(config_path)
    config_bytes = _require_file(files, config_path, "Docker config")
    config = _validate_config(config_bytes, config_digest)
    has_index = OCI_INDEX_ENTRY in files
    has_layout = OCI_LAYOUT_ENTRY in files
    if has_index != has_layout:
        _fail("OCI image layout requires both index.json and oci-layout")
    if has_index:
        _validate_oci_layout(files, config_digest, config_bytes, layer_paths)
        return config_digest, payload, False
    converted = _convert_legacy_layout(
        files, config_digest, config_bytes, config, layer_paths, repo_tags
    )
    return config_digest, converted, True


def _write_zip(path, infos, entries, comment):
    original_mode = path.stat().st_mode & 0o7777
    temporary_fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    os.close(temporary_fd)
    temporary = Path(temporary_name)
    try:
        with zipfile.ZipFile(temporary, "w", allowZip64=True) as archive:
            archive.comment = comment
            for info in infos:
                data = b"" if info.is_dir() else entries[info.filename]
                replacement = zipfile.ZipInfo(info.filename, info.date_time)
                replacement.compress_type = info.compress_type if info.compress_type in {
                    zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED
                } else zipfile.ZIP_STORED
                replacement.external_attr = info.external_attr
                replacement.internal_attr = info.internal_attr
                replacement.create_system = info.create_system
                replacement.extra = info.extra
                replacement.comment = info.comment
                archive.writestr(replacement, data)
        try:
            os.chmod(temporary, original_mode)
        except OSError:
            pass
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def normalize_pikg(path):
    """Normalize one PIKG in place and return the Docker image config digest."""
    path = Path(path)
    infos, entries, archive_comment = _read_zip(path)
    if APPDOC_SIGNATURE_ENTRY in entries:
        _fail("signed PIKG packages are not rewritten automatically")
    try:
        appdoc = json.loads(entries[APPDOC_ENTRY].decode("utf-8"))
        package_meta = json.loads(entries[PACKAGE_META_ENTRY].decode("utf-8"))
    except _METADATA_ERRORS as error:
        _fail(f"missing or invalid PIKG metadata: {error}")
    if not isinstance(appdoc, dict) or not isinstance(package_meta, dict):
        _fail("PIKG metadata must be JSON objects")
    if _appdoc_object_id(appdoc) != package_meta.get("app_doc_id"):
        _fail("PACKAGE_META app_doc_id does not match APPDOC")
    pkg_list = appdoc.get("pkg_list")
    if not isinstance(pkg_list, dict):
        _fail("APPDOC pkg_list is missing")
    docker_entries = [
        (key, value) for key, value in pkg_list.items()
        if isinstance(value, dict) and ("docker_image_name" in value or "docker_image_digest" in value)
    ]
    if len(docker_entries) != 1:
        _fail("PIKG must contain exactly one Docker image subpackage")
    key, docker_desc = docker_entries[0]
    package_objects = package_meta.get("package_objects")
    content_index = package_meta.get("content_index")
    if not isinstance(package_objects, dict) or not isinstance(content_index, dict):
        _fail("PACKAGE_META package_objects or content_index is missing")
    pkg_objid = docker_desc.get("pkg_objid")
    if not isinstance(pkg_objid, str) or pkg_objid not in package_objects:
        _fail("Docker subpackage PackageMeta is missing")
    package_meta_value = package_objects[pkg_objid]
    if not isinstance(package_meta_value, dict) or _package_object_id(package_meta_value) != pkg_objid:
        _fail("PackageMeta object ID mismatch")
    matching_content = [(digest, entry) for digest, entry in content_index.items()
                        if isinstance(entry, dict) and entry.get("sub_pkg_name") == key]
    if len(matching_content) != 1:
        _fail("content_index must describe exactly one Docker image payload")
    content_key, content_entry = matching_content[0]
    payload_path = f"{key}.tar.gz"
    if content_entry.get("format") != "tar.gz" or content_entry.get("path") != payload_path:
        _fail("invalid Docker image payload entry in content_index")
    content_digest = _canonical_digest(content_entry.get("digest"), "content_index digest")
    if content_key != content_entry.get("digest"):
        _fail("content_index digest key does not match its entry")
    payload = entries.get(payload_path)
    if not isinstance(payload, bytes):
        _fail(f"missing Docker image payload: {payload_path}")
    if len(payload) != content_entry.get("size"):
        _fail("Docker image payload size does not match content_index")
    payload_hex = _sha256_hex(payload)
    if "sha256:" + payload_hex != content_digest:
        _fail("Docker image payload digest does not match content_index")
    if package_meta_value.get("size") != len(payload) or package_meta_value.get("content") != _mix256_id(
        len(payload), payload_hex
    ):
        _fail("PackageMeta size or content does not match Docker image payload")
    config_digest, payload_after, layout_changed = _normalize_payload(payload)
    current_digest = docker_desc.get("docker_image_digest")
    if current_digest is None:
        _fail("APPDOC docker_image_digest is missing")
    _canonical_digest(current_digest, "APPDOC docker_image_digest")
    digest_changed = current_digest != config_digest
    if digest_changed:
        docker_desc["docker_image_digest"] = config_digest
    pkg_objid_changed = False
    if layout_changed:
        new_payload_hex = _sha256_hex(payload_after)
        new_size = len(payload_after)
        new_content_digest = "sha256:" + new_payload_hex
        package_meta_value["size"] = new_size
        package_meta_value["content"] = _mix256_id(new_size, new_payload_hex)
        new_pkg_objid = _package_object_id(package_meta_value)
        package_meta["package_objects"] = {
            (new_pkg_objid if objid == pkg_objid else objid): value
            for objid, value in package_objects.items()
        }
        new_content_entry = dict(content_entry)
        new_content_entry["digest"] = new_content_digest
        new_content_entry["size"] = new_size
        package_meta["content_index"] = {
            (new_content_digest if digest == content_key else digest): (
                new_content_entry if digest == content_key else entry
            )
            for digest, entry in content_index.items()
        }
        docker_desc["pkg_objid"] = new_pkg_objid
        pkg_objid_changed = new_pkg_objid != pkg_objid
        entries[payload_path] = payload_after
    new_app_doc_id = _appdoc_object_id(appdoc)
    app_doc_changed = package_meta.get("app_doc_id") != new_app_doc_id
    if app_doc_changed:
        package_meta["app_doc_id"] = new_app_doc_id
    if not (layout_changed or pkg_objid_changed or digest_changed or app_doc_changed):
        return config_digest
    entries[APPDOC_ENTRY] = _canonical_json(appdoc)
    entries[PACKAGE_META_ENTRY] = _canonical_json(package_meta)
    _write_zip(path, infos, entries, archive_comment)
    return config_digest

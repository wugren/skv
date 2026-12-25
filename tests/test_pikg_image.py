"""Offline tests for normalizing Docker image layouts inside BuckyOS PIKG files."""

import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import pikg_image


def jcs(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def mix256(size, digest_hex):
    varint = bytearray()
    value = size
    while value >= 0x80:
        varint.append((value & 0x7F) | 0x80)
        value //= 128
    varint.append(value & 0x7F)
    return "mix256:" + (bytes(varint) + bytes.fromhex(digest_hex)).hex()


def pack_tar_gz(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
    return gzip.compress(buffer.getvalue(), mtime=0)


def make_layer(content):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        data = content.encode("utf-8")
        info = tarfile.TarInfo("payload.txt")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def make_config(diff_ids):
    return {
        "architecture": "amd64",
        "os": "linux",
        "config": {"Env": ["PATH=/usr/bin:/bin"]},
        "rootfs": {"type": "layers", "diff_ids": diff_ids},
    }


def make_legacy_files():
    layer_tars = [make_layer("first"), make_layer("second")]
    diff_ids = ["sha256:" + hashlib.sha256(layer).hexdigest() for layer in layer_tars]
    config = make_config(diff_ids)
    config_bytes = json.dumps(config, separators=(",", ":")).encode("utf-8")
    config_hex = hashlib.sha256(config_bytes).hexdigest()
    layer_entries = []
    files = {}
    for index, layer_tar in enumerate(layer_tars):
        layer_hex = hashlib.sha256(layer_tar).hexdigest()
        path = f"{layer_hex}/layer.tar"
        files[path] = layer_tar
        files[f"{layer_hex}/VERSION"] = b"1.0"
        files[f"{layer_hex}/json"] = json.dumps({"id": layer_hex}).encode("utf-8")
        layer_entries.append(path)
    files[f"{config_hex}.json"] = config_bytes
    files["manifest.json"] = json.dumps(
        [{"Config": f"{config_hex}.json", "RepoTags": None, "Layers": layer_entries}]
    ).encode("utf-8")
    files["repositories"] = b"{}"
    return files, {
        "config_digest": "sha256:" + config_hex,
        "config_bytes": config_bytes,
        "config": config,
        "diff_ids": diff_ids,
        "layer_tars": layer_tars,
    }


def make_oci_files(*, oci_config_digest=None, repo_tags=None):
    layer_tars = [make_layer("first"), make_layer("second")]
    diff_ids = ["sha256:" + hashlib.sha256(layer).hexdigest() for layer in layer_tars]
    config = make_config(diff_ids)
    config_bytes = json.dumps(config, separators=(",", ":")).encode("utf-8")
    config_hex = hashlib.sha256(config_bytes).hexdigest()
    config_digest = "sha256:" + config_hex
    blobs = {config_hex: config_bytes}
    layer_hexes = []
    for layer_tar in layer_tars:
        compressed = gzip.compress(layer_tar, mtime=0)
        layer_hex = hashlib.sha256(compressed).hexdigest()
        blobs[layer_hex] = compressed
        layer_hexes.append(layer_hex)
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {
            "mediaType": "application/vnd.docker.container.image.v1+json",
            "size": len(config_bytes),
            "digest": oci_config_digest or config_digest,
        },
        "layers": [
            {
                "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                "size": len(blobs[layer_hex]),
                "digest": "sha256:" + layer_hex,
            }
            for layer_hex in layer_hexes
        ],
    }
    manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    manifest_hex = hashlib.sha256(manifest_bytes).hexdigest()
    blobs[manifest_hex] = manifest_bytes
    files = {f"blobs/sha256/{name}": data for name, data in blobs.items()}
    files["index.json"] = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                    "digest": "sha256:" + manifest_hex,
                    "size": len(manifest_bytes),
                }
            ],
        },
        separators=(",", ":"),
    ).encode("utf-8")
    files["oci-layout"] = json.dumps({"imageLayoutVersion": "1.0.0"}, separators=(",", ":")).encode("utf-8")
    files["manifest.json"] = json.dumps(
        [
            {
                "Config": f"blobs/sha256/{config_hex}",
                "RepoTags": repo_tags,
                "Layers": [f"blobs/sha256/{layer_hex}" for layer_hex in layer_hexes],
            }
        ],
        separators=(",", ":"),
    ).encode("utf-8")
    return files, {
        "config_digest": config_digest,
        "manifest_digest": "sha256:" + manifest_hex,
        "config_bytes": config_bytes,
        "layer_hexes": layer_hexes,
        "manifest_obj": manifest,
    }


BASE_APPDOC = {
    "schema_version": 1,
    "did": "did:bns:skv.wugren",
    "name": "skv",
    "version": "1.0.1",
    "owner": "did:bns:wugren",
    "author": "did:bns:wugren",
    "show_name": "SSH Key Vault",
    "categories": ["dapp"],
    "permissions": [],
    "selector_type": "single",
    "service_config_tips": {},
    "create_time": 1,
    "last_update_time": 1,
    "exp": 9999999999,
    "controller": "did:bns:wugren",
    "app_type": "dapp",
}


def write_pikg(path, payload, docker_digest, *, appdoc=None, pkg_name=None, docker_key="amd64_docker_image",
               extra_entries=None, include_docker=True):
    appdoc = dict(BASE_APPDOC if appdoc is None else appdoc)
    payload_hex = hashlib.sha256(payload).hexdigest()
    payload_size = len(payload)
    pkg_name = pkg_name or "nightly-linux-amd64.amd64_docker_image.skv.wugren.bns.did"
    package_value = {
        "name": pkg_name,
        "author": appdoc["author"],
        "owner": appdoc["owner"],
        "create_time": 1798190814,
        "last_update_time": 1798190814,
        "size": payload_size,
        "content": mix256(payload_size, payload_hex),
        "version": str(appdoc.get("version", "1.0.1")),
    }
    pkg_objid = "pkg:" + hashlib.sha256(jcs(package_value)).hexdigest()
    pkg_list = {}
    if include_docker:
        pkg_list[docker_key] = {
            "pkg_id": f"{pkg_name}#{package_value['version']}",
            "pkg_objid": pkg_objid,
            "docker_image_name": "ghcr.io/wugren/skv-server:latest",
            **({"docker_image_digest": docker_digest} if docker_digest is not None else {}),
            "selector": {"os": "linux", "arch": "x86_64"},
            "required": True,
        }
    appdoc["pkg_list"] = pkg_list
    package_meta = {
        "@schema": "buckyos.pikg.package-meta.v1",
        "app_doc_id": "appdoc:" + hashlib.sha256(jcs(appdoc)).hexdigest(),
        "package_objects": {pkg_objid: package_value} if include_docker else {},
        "content_index": (
            {
                "sha256:" + payload_hex: {
                    "sub_pkg_name": docker_key,
                    "path": f"{docker_key}.tar.gz",
                    "format": "tar.gz",
                    "size": payload_size,
                    "digest": "sha256:" + payload_hex,
                }
            }
            if include_docker
            else {}
        ),
    }
    entries = {
        "APPDOC.json": json.dumps(appdoc, ensure_ascii=False, indent=2).encode("utf-8"),
        "PACKAGE_META.json": json.dumps(package_meta, ensure_ascii=False, indent=2).encode("utf-8"),
    }
    if include_docker:
        entries[f"{docker_key}.tar.gz"] = payload
    entries.update(extra_entries or {})
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return appdoc, package_meta


def read_entries(path):
    with zipfile.ZipFile(path) as archive:
        return {info.filename: archive.read(info) for info in archive.infolist() if not info.is_dir()}


def read_payload_files(path, name="amd64_docker_image.tar.gz"):
    payload = read_entries(path)[name]
    files = {}
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        for member in archive.getmembers():
            if member.isfile():
                files[member.name.removeprefix("./")] = archive.extractfile(member).read()
    return payload, files


class NormalizePikg(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def assert_only_file(self, path):
        self.assertEqual([item.name for item in self.root.iterdir()], [path.name])

    def test_corrects_config_digest_for_oci_layout(self):
        files, info = make_oci_files()
        payload = pack_tar_gz(files)
        path = self.root / "package.pikg"
        write_pikg(path, payload, info["manifest_digest"])
        with zipfile.ZipFile(path, "a") as archive:
            archive.comment = b"fixture-comment"
        before_meta = read_entries(path)
        self.assertNotEqual(info["manifest_digest"], info["config_digest"])

        config_digest = pikg_image.normalize_pikg(path)

        self.assertEqual(config_digest, info["config_digest"])
        after = read_entries(path)
        appdoc = json.loads(after["APPDOC.json"])
        package_meta = json.loads(after["PACKAGE_META.json"])
        desc = appdoc["pkg_list"]["amd64_docker_image"]
        self.assertEqual(desc["docker_image_digest"], info["config_digest"])
        self.assertEqual(package_meta["app_doc_id"], "appdoc:" + hashlib.sha256(jcs(appdoc)).hexdigest())
        self.assertEqual(after["amd64_docker_image.tar.gz"], payload)
        self.assertEqual(package_meta["content_index"], json.loads(before_meta["PACKAGE_META.json"])["content_index"])
        self.assertEqual(package_meta["package_objects"], json.loads(before_meta["PACKAGE_META.json"])["package_objects"])
        with zipfile.ZipFile(path) as archive:
            self.assertEqual(archive.comment, b"fixture-comment")

        rewritten = path.read_bytes()
        self.assertEqual(pikg_image.normalize_pikg(path), info["config_digest"])
        self.assertEqual(path.read_bytes(), rewritten)
        self.assert_only_file(path)

    def test_converts_classic_layout_and_updates_metadata(self):
        files, info = make_legacy_files()
        payload = pack_tar_gz(files)
        path = self.root / "package.pikg"
        write_pikg(path, payload, info["config_digest"])

        config_digest = pikg_image.normalize_pikg(path)

        self.assertEqual(config_digest, info["config_digest"])
        new_payload, layout = read_payload_files(path)
        self.assertNotEqual(new_payload, payload)
        self.assertIn("index.json", layout)
        self.assertIn("oci-layout", layout)
        self.assertIn("manifest.json", layout)
        config_hex = info["config_digest"].removeprefix("sha256:")
        self.assertEqual(layout[f"blobs/sha256/{config_hex}"], info["config_bytes"])
        self.assertNotIn(f"{config_hex}.json", layout)
        self.assertNotIn("repositories", layout)
        self.assertFalse(any(name.endswith(("layer.tar", "/json", "/VERSION")) for name in layout))

        archive_manifest = json.loads(layout["manifest.json"])
        self.assertEqual(len(archive_manifest), 1)
        self.assertEqual(archive_manifest[0]["Config"], f"blobs/sha256/{config_hex}")
        self.assertIsNone(archive_manifest[0]["RepoTags"])
        index = json.loads(layout["index.json"])
        manifest_descriptor = index["manifests"][0]
        manifest_hex = manifest_descriptor["digest"].removeprefix("sha256:")
        manifest_bytes = layout[f"blobs/sha256/{manifest_hex}"]
        self.assertEqual("sha256:" + hashlib.sha256(manifest_bytes).hexdigest(), manifest_descriptor["digest"])
        self.assertEqual(manifest_descriptor["size"], len(manifest_bytes))
        manifest = json.loads(manifest_bytes)
        self.assertEqual(manifest["config"]["digest"], info["config_digest"])
        self.assertEqual(manifest["config"]["size"], len(info["config_bytes"]))
        self.assertEqual(len(manifest["layers"]), len(info["diff_ids"]))
        for layer, expected_hex, expected_diff_id in zip(manifest["layers"], info["layer_tars"], info["diff_ids"]):
            layer_hex = layer["digest"].removeprefix("sha256:")
            compressed = layout[f"blobs/sha256/{layer_hex}"]
            self.assertEqual("sha256:" + hashlib.sha256(compressed).hexdigest(), layer["digest"])
            self.assertEqual(layer["size"], len(compressed))
            self.assertEqual("sha256:" + hashlib.sha256(gzip.decompress(compressed)).hexdigest(), expected_diff_id)
            self.assertEqual(gzip.decompress(compressed), expected_hex)
        self.assertEqual(
            archive_manifest[0]["Layers"], [f"blobs/sha256/{layer['digest'].removeprefix('sha256:')}" for layer in manifest["layers"]]
        )

        entries = read_entries(path)
        appdoc = json.loads(entries["APPDOC.json"])
        package_meta = json.loads(entries["PACKAGE_META.json"])
        desc = appdoc["pkg_list"]["amd64_docker_image"]
        self.assertEqual(desc["docker_image_digest"], info["config_digest"])
        new_payload_hex = hashlib.sha256(new_payload).hexdigest()
        new_digest = "sha256:" + new_payload_hex
        self.assertEqual(list(package_meta["content_index"]), [new_digest])
        entry = package_meta["content_index"][new_digest]
        self.assertEqual(entry["digest"], new_digest)
        self.assertEqual(entry["size"], len(new_payload))
        self.assertEqual(entry["path"], "amd64_docker_image.tar.gz")
        package_objects = package_meta["package_objects"]
        self.assertIn(desc["pkg_objid"], package_objects)
        package_value = package_objects[desc["pkg_objid"]]
        self.assertEqual(desc["pkg_objid"], "pkg:" + hashlib.sha256(jcs(package_value)).hexdigest())
        self.assertEqual(package_value["size"], len(new_payload))
        self.assertEqual(package_value["content"], mix256(len(new_payload), new_payload_hex))
        self.assertEqual(package_meta["app_doc_id"], "appdoc:" + hashlib.sha256(jcs(appdoc)).hexdigest())

        rewritten = path.read_bytes()
        self.assertEqual(pikg_image.normalize_pikg(path), info["config_digest"])
        self.assertEqual(path.read_bytes(), rewritten)
        self.assert_only_file(path)

    def reject(self, payload, message, **write_kwargs):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "package.pikg"
            write_pikg(path, payload, write_kwargs.pop("docker_digest", None), **write_kwargs)
            before = path.read_bytes()
            with self.assertRaisesRegex(pikg_image.PikgImageError, message):
                pikg_image.normalize_pikg(path)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual([item.name for item in root.iterdir()], [path.name])

    def test_rejects_config_digest_mismatches(self):
        files, info = make_legacy_files()
        config_name = next(name for name in files if name.endswith(".json") and name != "manifest.json")
        files[config_name] = files[config_name] + b" "
        self.reject(pack_tar_gz(files), "config content does not match its digest", docker_digest=info["config_digest"])

        files, info = make_oci_files(oci_config_digest="sha256:" + "0" * 64)
        self.reject(
            pack_tar_gz(files),
            "does not match OCI config digest",
            docker_digest=info["config_digest"],
        )

    def test_rejects_incomplete_or_malformed_layout(self):
        files, info = make_oci_files()

        missing_config = dict(files)
        del missing_config["manifest.json"]
        self.reject(pack_tar_gz(missing_config), "missing Docker archive manifest", docker_digest=info["config_digest"])

        only_index = dict(files)
        del only_index["oci-layout"]
        self.reject(pack_tar_gz(only_index), "requires both index.json and oci-layout", docker_digest=info["config_digest"])

        only_layout = dict(files)
        del only_layout["index.json"]
        self.reject(pack_tar_gz(only_layout), "requires both index.json and oci-layout", docker_digest=info["config_digest"])

        multiple_archive = dict(files)
        archive_manifest = json.loads(multiple_archive["manifest.json"])
        multiple_archive["manifest.json"] = json.dumps(archive_manifest * 2).encode("utf-8")
        self.reject(
            pack_tar_gz(multiple_archive),
            "exactly one image",
            docker_digest=info["config_digest"],
        )

        multiple_index = dict(files)
        index = json.loads(multiple_index["index.json"])
        multiple_index["index.json"] = json.dumps({"schemaVersion": 2, "manifests": index["manifests"] * 2}).encode()
        self.reject(
            pack_tar_gz(multiple_index),
            "exactly one image manifest",
            docker_digest=info["config_digest"],
        )

        missing_blob = dict(files)
        layer_path = next(name for name in missing_blob if name.startswith("blobs/sha256/") and name != f"blobs/sha256/{info['config_digest'].removeprefix('sha256:')}")
        del missing_blob[layer_path]
        self.reject(pack_tar_gz(missing_blob), "missing OCI layer blob", docker_digest=info["config_digest"])

        missing_config_blob = dict(files)
        config_hex = info["config_digest"].removeprefix("sha256:")
        missing_config_blob[f"{config_hex}.json"] = info["config_bytes"]
        archive_manifest = json.loads(missing_config_blob["manifest.json"])
        archive_manifest[0]["Config"] = f"{config_hex}.json"
        missing_config_blob["manifest.json"] = json.dumps(archive_manifest).encode("utf-8")
        del missing_config_blob[f"blobs/sha256/{config_hex}"]
        self.reject(
            pack_tar_gz(missing_config_blob),
            "missing OCI config blob",
            docker_digest=info["config_digest"],
        )

        mismatched_layers = dict(files)
        archive_manifest = json.loads(mismatched_layers["manifest.json"])
        archive_manifest[0]["Layers"] = list(reversed(archive_manifest[0]["Layers"]))
        mismatched_layers["manifest.json"] = json.dumps(archive_manifest).encode("utf-8")
        self.reject(
            pack_tar_gz(mismatched_layers),
            "layers do not match OCI image manifest",
            docker_digest=info["config_digest"],
        )

        bad_json = dict(files)
        bad_json["index.json"] = b"{invalid"
        self.reject(pack_tar_gz(bad_json), "invalid index.json", docker_digest=info["config_digest"])

        self.reject(
            pack_tar_gz(files),
            "signed PIKG packages",
            docker_digest=info["config_digest"],
            extra_entries={"APPDOC.jwt": b"a.b.c"},
        )

        self.reject(
            pack_tar_gz(files),
            "exactly one Docker image subpackage",
            docker_digest=info["config_digest"],
            include_docker=False,
        )

        legacy_files, legacy_info = make_legacy_files()
        layer_name = next(name for name in legacy_files if name.endswith("layer.tar"))
        legacy_files[layer_name] = legacy_files[layer_name] + b"\0"
        self.reject(
            pack_tar_gz(legacy_files),
            "does not match rootfs.diff_ids",
            docker_digest=legacy_info["config_digest"],
        )

    def test_rejects_corrupt_compressed_data(self):
        files, info = make_oci_files()
        payload = pack_tar_gz(files)
        self.reject(payload[: len(payload) // 2], "payload is not a valid tar.gz|cannot read image payload",
                    docker_digest=info["manifest_digest"])
        self.reject(gzip.compress(b"not a tar", mtime=0), "payload is not a valid tar.gz",
                    docker_digest=info["manifest_digest"])

        legacy_files, legacy_info = make_legacy_files()
        layer_name = next(name for name in legacy_files if name.endswith("layer.tar"))
        legacy_files[layer_name] = b"\x1f\x8b\x08\x00" + b"\x00" * 12
        self.reject(pack_tar_gz(legacy_files), "invalid gzip Docker layer",
                    docker_digest=legacy_info["config_digest"])

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "package.pikg"
            write_pikg(path, payload, info["manifest_digest"])
            raw = path.read_bytes()
            offset = raw.find(payload)
            self.assertGreater(offset, 0)
            corrupted = bytearray(raw)
            corrupted[offset + len(payload) // 2] ^= 0xFF
            path.write_bytes(corrupted)
            before = path.read_bytes()
            with self.assertRaisesRegex(pikg_image.PikgImageError, "cannot read PIKG archive"):
                pikg_image.normalize_pikg(path)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual([item.name for item in root.iterdir()], [path.name])

    def test_rejects_unsupported_compression_and_missing_digest(self):
        files, info = make_oci_files()
        payload = pack_tar_gz(files)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "package.pikg"
            write_pikg(path, payload, info["manifest_digest"])
            entries = read_entries(path)
            payload_bytes = entries.pop("amd64_docker_image.tar.gz")
            with zipfile.ZipFile(path, "w") as archive:
                for name, data in entries.items():
                    archive.writestr(name, data)
                archive.writestr("amd64_docker_image.tar.gz", payload_bytes,
                                 compress_type=zipfile.ZIP_LZMA)
            before = path.read_bytes()
            with self.assertRaisesRegex(pikg_image.PikgImageError, "unsupported ZIP compression method"):
                pikg_image.normalize_pikg(path)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual([item.name for item in root.iterdir()], [path.name])

        self.reject(payload, "docker_image_digest is missing")

    def test_preserves_zip_metadata(self):
        files, info = make_oci_files()
        payload = pack_tar_gz(files)
        path = self.root / "package.pikg"
        write_pikg(path, payload, info["manifest_digest"])
        entries = read_entries(path)
        with zipfile.ZipFile(path, "w") as archive:
            archive.comment = b"archive-comment"
            for name, data in entries.items():
                entry = zipfile.ZipInfo(name, date_time=(2020, 1, 2, 3, 4, 6))
                entry.compress_type = zipfile.ZIP_STORED
                entry.external_attr = 0o100755 << 16
                entry.internal_attr = 1
                entry.extra = b"\xfe\xca\x04\x00test"
                entry.comment = b"entry-comment"
                archive.writestr(entry, data)
        pikg_image.normalize_pikg(path)
        with zipfile.ZipFile(path) as archive:
            self.assertEqual(archive.comment, b"archive-comment")
            for entry in archive.infolist():
                self.assertEqual(entry.extra, b"\xfe\xca\x04\x00test")
                self.assertEqual(entry.comment, b"entry-comment")
                self.assertEqual(entry.external_attr, 0o100755 << 16)
                self.assertEqual(entry.internal_attr, 1)

    def test_rejects_unencodable_metadata(self):
        files, info = make_oci_files()
        payload = pack_tar_gz(files)

        def reject_entries(transform, message):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                path = root / "package.pikg"
                write_pikg(path, payload, info["manifest_digest"])
                entries = read_entries(path)
                transform(entries)
                with zipfile.ZipFile(path, "w") as archive:
                    for name, data in entries.items():
                        archive.writestr(name, data)
                before = path.read_bytes()
                with self.assertRaisesRegex(pikg_image.PikgImageError, message):
                    pikg_image.normalize_pikg(path)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual([item.name for item in root.iterdir()], [path.name])

        deep = b'{"schema_version":1,"deep":' + b"[" * 10500 + b"]" * 10500 + b"}"
        reject_entries(
            lambda entries: entries.__setitem__("APPDOC.json", deep),
            "missing or invalid PIKG metadata|invalid JSON metadata",
        )
        surrogate = json.dumps({"schema_version": 1, "bad": "\ud800"}, ensure_ascii=True).encode("ascii")
        reject_entries(lambda entries: entries.__setitem__("APPDOC.json", surrogate), "invalid JSON metadata")

        legacy_files, legacy_info = make_legacy_files()
        manifest = json.loads(legacy_files["manifest.json"])
        manifest[0]["RepoTags"] = ["\ud800"]
        legacy_files["manifest.json"] = json.dumps(manifest, ensure_ascii=True).encode("ascii")
        self.reject(
            pack_tar_gz(legacy_files),
            "invalid RepoTags",
            docker_digest=legacy_info["config_digest"],
        )

    def test_rejects_malformed_zip_directory_and_deep_json(self):
        files, info = make_oci_files()
        payload = pack_tar_gz(files)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "package.pikg"
            write_pikg(path, payload, info["manifest_digest"])
            data = bytearray(path.read_bytes())
            central = data.find(b"PK\x01\x02")
            self.assertGreater(central, 0)
            data[central + 6:central + 8] = (126).to_bytes(2, "little")
            path.write_bytes(data)
            before = path.read_bytes()
            with self.assertRaisesRegex(pikg_image.PikgImageError, "cannot open PIKG archive"):
                pikg_image.normalize_pikg(path)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual([item.name for item in root.iterdir()], [path.name])

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "package.pikg"
            write_pikg(path, payload, info["manifest_digest"])
            entries = read_entries(path)
            with zipfile.ZipFile(path, "w") as archive:
                for name, data in entries.items():
                    archive.writestr(
                        name,
                        b"[" * 20000 + b"]" * 20000 if name == "PACKAGE_META.json" else data,
                    )
            before = path.read_bytes()
            with self.assertRaisesRegex(pikg_image.PikgImageError, "missing or invalid PIKG metadata"):
                pikg_image.normalize_pikg(path)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual([item.name for item in root.iterdir()], [path.name])

    def test_already_normalized_is_noop(self):
        files, info = make_oci_files()
        payload = pack_tar_gz(files)
        path = self.root / "package.pikg"
        write_pikg(path, payload, info["config_digest"])
        before = path.read_bytes()
        self.assertEqual(pikg_image.normalize_pikg(path), info["config_digest"])
        self.assertEqual(path.read_bytes(), before)
        self.assert_only_file(path)


class Documentation(unittest.TestCase):
    def test_documents_oci_layout_normalization(self):
        docs = (ROOT / "docs/modules/ssh-agent.md").read_text(encoding="utf-8")
        for text in ["OCI layout", "index.json", "oci-layout", "blobs/sha256", "config digest", "classic", "containerd"]:
            self.assertIn(text, docs)


if __name__ == "__main__":
    unittest.main()

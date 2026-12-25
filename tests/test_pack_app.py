"""Offline tests for the skv-agent App packaging script."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import pack_app


class OfflinePack(unittest.TestCase):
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
        self.dist = self.root / "dist"
        self.dist.mkdir()
        self.target = self.dist / self.project["pikg_file"]
        self.target.write_bytes(b"previous-package")
        self.did = f"did:bns:{self.app['name']}.{self.app['owner'].removeprefix('did:bns:')}"
        self.original_load = pack_app.load_metadata

    def test_success_replaces_existing_package(self):
        calls = []

        def fake_pack(owner, output, *, announce=True):
            calls.append((owner, Path(output), announce))
            Path(output).write_bytes(b"new-package")
            return {"image_id": "sha256:" + "1" * 64, "pikg_digest": "sha256:" + "2" * 64}

        output = io.StringIO()
        with patch.object(pack_app, "ROOT", self.root), \
             patch.object(pack_app, "DIST", self.dist), \
             patch.object(pack_app, "load_metadata", lambda: self.original_load(self.root)), \
             patch.object(pack_app.packaging, "pack_image", side_effect=fake_pack), \
             patch.object(pack_app.subprocess, "run") as run, \
             redirect_stdout(output):
            code = pack_app.main([])
        self.assertEqual(code, 0)
        self.assertFalse(run.called)
        self.assertEqual(self.target.read_bytes(), b"new-package")
        self.assertEqual(len(calls), 1)
        owner, temp_output, announce = calls[0]
        self.assertEqual(owner, "did:bns:wugren")
        self.assertFalse(announce)
        self.assertEqual(temp_output.name, self.project["pikg_file"])
        self.assertEqual(temp_output.parent.parent, self.dist)
        self.assertTrue(temp_output.parent.name.startswith(".pack-"))
        self.assertFalse(temp_output.parent.exists())
        self.assertEqual(list(self.dist.glob(".pack-*")), [])
        text = output.getvalue()
        for part in [self.did, self.app["version"], "sha256:" + "1" * 64,
                     "sha256:" + "2" * 64, "dist/" + self.project["pikg_file"]]:
            self.assertIn(part, text)


if __name__ == "__main__":
    unittest.main()

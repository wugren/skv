"""Tool discovery and consent. All installation and network activity is simulated."""

import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/tls-wasm"))
import wasm_tools as tools

TARGET_KEY = tools.TARGET.upper() if os.name == "nt" else tools.TARGET


class Terminal(io.StringIO):
    def isatty(self):
        return True


class ToolTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cache = root / "tools"
        self.enterContext(patch.dict(os.environ, {"PATH": str(root)}, clear=True))
        self.enterContext(patch.multiple(tools, WINDOWS_X64=True, CACHE=self.cache))
        self.stderr = self.enterContext(patch("sys.stderr", Terminal()))
        self.enterContext(patch("sys.stdin", Terminal("y\n")))
        self.target = self.enterContext(patch.object(tools, "has_target", return_value=True))
        self.unpack = self.enterContext(patch.object(tools, "unpack_release"))
        self.probe = self.enterContext(patch.object(tools, "probe", side_effect=self.output))
        self.which = self.enterContext(patch.object(tools.shutil, "which", side_effect=self.resolve))
        self.run_cmd = self.enterContext(patch.object(subprocess, "run"))
        self.missing = set()

    def resolve(self, name, path=None):
        if name in self.missing:
            return None
        return str(Path(path or ".") / name)

    @staticmethod
    def output(command, *args):
        name = Path(command).stem
        if name in ("wasm-bindgen", "custom-wasm-bindgen") and args == ("--version",):
            return "wasm-bindgen 0.2.130"
        if name in ("clang", "custom-clang") and args == ("--print-targets",):
            return "wasm32"
        if name in ("llvm-ar", "custom-ar") and args == ("--help",):
            return "OVERVIEW: LLVM Archiver\nUSAGE: llvm-ar [options] [-]<operation>[modifiers]"
        if name == "ar" and args == ("--version",):
            return "GNU ar (GNU Binutils) 2.40"
        if name == "cargo":
            return "cargo 1.90.0" if args == ("--version",) else "Rust's package manager"
        return ""

    def test_cli_missing_or_incompatible(self):
        for missing in (True, False):
            with self.subTest(missing=missing):
                if missing:
                    self.missing.add("wasm-bindgen")
                else:
                    self.missing.clear()
                    self.probe.side_effect = lambda cmd, *a: (
                        "wasm-bindgen 0.2.1" if Path(cmd).name == "wasm-bindgen" else self.output(cmd, *a))
                with patch("sys.stdin", Terminal(" YES \n")), patch.object(tools, "CACHE", self.cache / str(missing)):
                    _, cli = tools.prepare_tools()
                self.assertIn("wasm-bindgen-0.2.130", cli)
                self.assertIn("0.2.130", self.unpack.call_args.args[0])
                self.assertEqual(self.unpack.call_args.args[1], tools.BINDGEN_SHA["0.2.130"])
        self.assertEqual(self.unpack.call_count, 2)

    def test_target_and_llvm(self):
        self.target.side_effect = [False, True]
        tools.prepare_tools()
        self.run_cmd.assert_called_once_with(["rustup", "target", "add", tools.TARGET],
                                             cwd=tools.ROOT, check=True)
        self.unpack.assert_not_called()
        self.target.side_effect = None
        for name, key in [("clang", "CC"), ("llvm-ar", "AR")]:
            self.missing = {name}
            with patch("sys.stdin", Terminal("y\n")), patch.object(tools, "CACHE", self.cache / name):
                env, _ = tools.prepare_tools()
            self.assertIn("llvm-" + tools.LLVM, env[key + "_" + TARGET_KEY.replace("-", "_")])
            self.assertEqual(self.unpack.call_args.args[1], tools.LLVM_SHA)

    def test_overrides_and_reuse(self):
        os.environ.update(WASM_BINDGEN="./tools/custom-wasm-bindgen",
                          CC_wasm32_unknown_unknown="./tools/custom-clang",
                          AR_wasm32_unknown_unknown="./tools/custom-ar")
        before = os.environ.copy()
        with patch.object(tools, "confirm", side_effect=AssertionError):
            for _ in range(2):
                env, cli = tools.prepare_tools()
                self.assertEqual(cli, os.path.abspath(before["WASM_BINDGEN"]))
                self.probe.assert_any_call(cli, "--version")
                for prefix, arg in (("CC_", "--print-targets"), ("AR_", "--help")):
                    key = prefix + TARGET_KEY.replace("-", "_")
                    self.assertEqual(env[key], os.path.abspath(before[key]))
                    self.probe.assert_any_call(env[key], arg)
        self.assertEqual(os.environ.copy(), before)
        self.unpack.assert_not_called()
        self.run_cmd.assert_not_called()

    def test_relative_path_and_hyphenated_overrides(self):
        os.environ.update({"PATH": "./tools", "CC_" + tools.TARGET: "./other/custom-clang",
                           "AR_" + tools.TARGET: "./other/ar", "CC_wasm32_unknown_unknown": "ignored",
                           "AR_wasm32_unknown_unknown": "ignored"})
        before = os.environ.copy()
        with patch.object(tools, "confirm", side_effect=AssertionError):
            env, cli = tools.prepare_tools()
        self.assertEqual(cli, os.path.abspath("./tools/wasm-bindgen"))
        self.probe.assert_any_call(cli, "--version")
        for prefix, arg in (("CC_", "--print-targets"), ("AR_", "--version")):
            key = prefix + TARGET_KEY
            self.assertEqual(env[key], os.path.abspath(before[key]))
            self.assertEqual(env[key.replace("-", "_")], env[key])
            self.probe.assert_any_call(env[key], arg)
        self.assertEqual(os.environ.copy(), before)
        self.unpack.assert_not_called()
        self.run_cmd.assert_not_called()

    def test_non_archiver_rejected_before_install_prompt(self):
        self.missing.add("wasm-bindgen")
        for key in ("AR_wasm32_unknown_unknown", "AR_" + tools.TARGET):
            with self.subTest(key=key), patch.dict(os.environ, {key: "cargo"}), \
                    patch.object(tools, "confirm") as confirm:
                with self.assertRaisesRegex(tools.ToolError, key):
                    tools.prepare_tools()
                self.probe.assert_any_call(os.path.abspath("cargo"), "--help")
                confirm.assert_not_called()
        self.unpack.assert_not_called()
        self.run_cmd.assert_not_called()

    def test_bad_override_and_install_errors(self):
        self.missing.add("invalid")
        for key in ("WASM_BINDGEN", "CC_wasm32_unknown_unknown", "AR_wasm32_unknown_unknown"):
            with patch.dict(os.environ, {key: "invalid"}), self.assertRaisesRegex(tools.ToolError, key):
                tools.prepare_tools()
        self.unpack.assert_not_called()
        self.missing.add("wasm-bindgen")
        self.unpack.side_effect = OSError("offline")
        with self.assertRaisesRegex(OSError, "offline"):
            tools.prepare_tools()
        self.assertFalse(list(self.cache.iterdir()))

    def test_checksum_precedes_extraction(self):
        self.cache.mkdir()
        with patch("urllib.request.urlopen", return_value=io.BytesIO(b"corrupt")), \
                self.assertRaisesRegex(tools.ToolError, "SHA-256"):
            unpack_original("https://example.invalid/archive", "0" * 64, self.cache)
        self.run_cmd.assert_not_called()

    def test_consent_boundaries(self):
        self.target.return_value = False
        self.missing.update(["wasm-bindgen", "clang"])
        for stream in [Terminal("n\n"), Terminal("\n"), Terminal("maybe\n"), Terminal(""),
                       io.StringIO("yes\n"), None]:
            with patch("sys.stdin", stream), self.assertRaisesRegex(tools.ToolError, "cancelled"):
                tools.prepare_tools()
        with patch("builtins.input", side_effect=KeyboardInterrupt), self.assertRaises(tools.ToolError):
            tools.prepare_tools()
        self.run_cmd.assert_not_called()
        self.unpack.assert_not_called()
        self.assertFalse(self.cache.exists())
        self.assertIn("Manual:", self.stderr.getvalue())
        for answer in ["y", " YES "]:
            self.stderr.seek(0)
            self.stderr.truncate()
            self.target.side_effect = [False, True]
            with patch("builtins.input", return_value=answer) as reply, \
                    patch.object(tools, "CACHE", self.cache / answer.strip()):
                tools.prepare_tools()
            reply.assert_called_once()
            prompt = self.stderr.getvalue().split("[y/N]")[0]
            for text in (tools.TARGET, "0.2.130", tools.LLVM, "github.com", str(self.cache)):
                self.assertIn(text, prompt)
        self.assertEqual(self.unpack.call_count, 4)


unpack_original = tools.unpack_release

if __name__ == "__main__":
    unittest.main(verbosity=2)

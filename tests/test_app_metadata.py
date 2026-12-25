"""Unit and documentation checks for the SKV app identity contract."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import pack_app
import publish_app


LOCALES = ["en", "zh-CN", "zh-TW", "ja", "ko", "fr", "de", "es", "ru", "ar"]
TITLES = {
    "en": "SSH Key Vault",
    "zh-CN": "SSH 密钥库",
    "zh-TW": "SSH 金鑰庫",
    "ja": "SSH キー保管庫",
    "ko": "SSH 키 볼트",
    "fr": "Coffre de clés SSH",
    "de": "SSH-Schlüsseltresor",
    "es": "Bóveda de claves SSH",
    "ru": "Хранилище ключей SSH",
    "ar": "خزنة مفاتيح SSH",
}
DESCRIPTIONS = {
    "en": "An SSH key vault that supports remote signing.",
    "zh-CN": "一个支持远程签名的SSH密钥库",
    "zh-TW": "一個支援遠端簽名的 SSH 金鑰庫",
    "ja": "リモート署名をサポートする SSH キー保管庫",
    "ko": "원격 서명을 지원하는 SSH 키 볼트",
    "fr": "Un coffre de clés SSH prenant en charge la signature à distance.",
    "de": "Ein SSH-Schlüsseltresor, der Remote-Signatur unterstützt.",
    "es": "Una bóveda de claves SSH compatible con la firma remota.",
    "ru": "Хранилище ключей SSH с поддержкой удалённой подписи.",
    "ar": "خزنة مفاتيح SSH تدعم التوقيع عن بُعد",
}


class AppMetadata(unittest.TestCase):
    def setUp(self):
        self.app = json.loads((ROOT / "dapp_meta/app.json").read_text(encoding="utf-8"))
        self.project = json.loads((ROOT / "dapp_meta/pikg.json").read_text(encoding="utf-8"))

    def test_identity_and_metadata_contract(self):
        self.assertEqual(self.app["name"], "skv")
        self.assertEqual(self.app["show_name"], "SSH Key Vault")
        self.assertEqual(self.app["did"], "did:bns:skv.wugren")
        self.assertEqual(self.app["owner"], "did:bns:wugren")
        self.assertEqual(self.app["author"], "did:bns:wugren")
        self.assertEqual(self.app["version"], "1.0.1")
        self.assertEqual(self.project["pikg_file"], "skv-1.0.1.pikg")
        self.assertEqual(
            self.project["sub_pkgs"]["amd64_docker_image"]["source"],
            {"type": "docker-image", "image": "ghcr.io/wugren/skv-server:latest"},
        )
        app, project = pack_app.load_metadata(ROOT)
        self.assertEqual(
            (app["name"], app["show_name"], app["did"]),
            ("skv", "SSH Key Vault", "did:bns:skv.wugren"),
        )
        self.assertEqual(app["presentation"], self.app["presentation"])
        self.assertEqual(project["pikg_file"], "skv-1.0.1.pikg")

        for label, mutate in [
            ("did", lambda value: value.update(did="did:bns:skv.other")),
            ("pikg_file", lambda value: value.update(pikg_file="skv-1.0.2.pikg")),
        ]:
            with self.subTest(field=label), tempfile.TemporaryDirectory() as temp:
                meta = Path(temp) / "dapp_meta"
                meta.mkdir()
                app_value = json.loads(json.dumps(self.app))
                project_value = json.loads(json.dumps(self.project))
                mutate(app_value if label == "did" else project_value)
                (meta / "app.json").write_text(json.dumps(app_value), encoding="utf-8")
                (meta / "pikg.json").write_text(json.dumps(project_value), encoding="utf-8")
                with self.assertRaises(pack_app.PackError):
                    pack_app.load_metadata(Path(temp))

    def test_presentation_localization(self):
        presentation = self.app["presentation"]
        self.assertEqual(
            set(presentation),
            {"title", "summary", "description", "icons", "links", "license"},
        )
        for field in ("title", "summary", "description"):
            self.assertEqual(set(presentation[field]), set(LOCALES), field)
        self.assertEqual(presentation["title"], TITLES)
        self.assertEqual(presentation["summary"], DESCRIPTIONS)
        self.assertEqual(presentation["description"], DESCRIPTIONS)
        self.assertEqual(presentation["icons"], {})
        self.assertEqual(presentation["links"], {"app_icon_url": "icon.svg"})
        self.assertEqual(presentation["license"], "")


class ConsoleAndRuntimeContract(unittest.TestCase):
    def test_console_branding_and_locale_key(self):
        shell = (ROOT / "src/skv-server/console/index.html").read_text(encoding="utf-8")
        self.assertIn("<title>SKV · 服务端管理台</title>", shell)
        self.assertEqual(shell.count("<b>SKV</b>"), 2)
        self.assertNotIn("skv-agent", shell)
        script = (ROOT / "src/skv-server/console/app.js").read_text(encoding="utf-8")
        self.assertIn("const key = 'skv.locale';", script)
        self.assertIn('document.title = t("SKV · 服务端管理台");', script)
        self.assertIn("link.textContent + ' · SKV'", script)
        self.assertNotIn("skv-agent", script)
        for locale in ["en", "zh-TW", "ja", "ko", "fr", "de", "es", "ru", "ar"]:
            catalog = (
                ROOT / "src/skv-server/console/locales" / f"{locale}.js"
            ).read_text(encoding="utf-8")
            self.assertIn('"SKV · 服务端管理台": "SKV · ', catalog, locale)
            self.assertNotIn("skv-agent", catalog, locale)

    def test_console_icon_asset_and_route(self):
        shell = (ROOT / "src/skv-server/console/index.html").read_text(encoding="utf-8")
        self.assertIn('<link rel="icon" type="image/svg+xml" href="/icon.svg">', shell)
        icon_path = ROOT / "src/skv-server/console/icon.svg"
        root = ET.fromstring(icon_path.read_text(encoding="utf-8"))
        ns = {"svg": "http://www.w3.org/2000/svg"}
        self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertEqual(root.get("viewBox"), "0 0 64 64")
        stops = root.findall(".//svg:linearGradient/svg:stop", ns)
        self.assertEqual(
            [stop.get("stop-color") for stop in stops],
            ["#4468ef", "#5b7cf8"],
        )
        rect = root.find("svg:rect", ns)
        self.assertIsNotNone(rect)
        self.assertEqual(
            (rect.get("width"), rect.get("height"), rect.get("rx"), rect.get("fill")),
            ("64", "64", "19", "url(#skv-icon-bg)"),
        )
        key = root.find("svg:g", ns)
        self.assertIsNotNone(key)
        self.assertEqual(
            (key.get("transform"), key.get("stroke"), key.get("stroke-width"),
             key.get("stroke-linecap"), key.get("stroke-linejoin")),
            ("translate(14 14) scale(1.5)", "#fff", "1.9", "round", "round"),
        )
        circle = key.find("svg:circle", ns)
        self.assertIsNotNone(circle)
        self.assertEqual(
            (circle.get("cx"), circle.get("cy"), circle.get("r")),
            ("8.2", "12", "3.4"),
        )
        path = key.find("svg:path", ns)
        self.assertIsNotNone(path)
        self.assertEqual(path.get("d"), "M11.6 12H20M17.2 12v3M19.8 12v2.2")
        console = (ROOT / "src/skv-server/src/console.rs").read_text(encoding="utf-8")
        self.assertIn(
            '("/icon.svg", "image/svg+xml", include_bytes!("../console/icon.svg").as_slice()),',
            console,
        )
        link = json.loads(
            (ROOT / "dapp_meta/app.json").read_text(encoding="utf-8")
        )["presentation"]["links"]["app_icon_url"]
        self.assertEqual(link, "icon.svg")
        self.assertTrue((ROOT / "src/skv-server/console" / link).is_file())

    def test_cli_and_shim_default_identifiers(self):
        main = (ROOT / "src/skv-server/src/main.rs").read_text(encoding="utf-8")
        self.assertIn("management console for SKV", main)
        self.assertNotIn("for skv-agent", main)
        endpoint = (ROOT / "src/skv-shim/src/endpoint.rs").read_text(encoding="utf-8")
        self.assertIn('format!("{PIPE_PREFIX}skv-{}", sid.text)', endpoint)
        self.assertNotIn("PIPE_PREFIX}skv-agent-", endpoint)
        config = (ROOT / "src/skv-shim/config.example.yaml").read_text(encoding="utf-8")
        self.assertIn(r"\\.\pipe\skv-<用户SID>", config)
        self.assertIn(r"'\\.\pipe\skv-example'", config)
        self.assertNotIn("skv-agent", config)
        docs = (ROOT / "docs/modules/ssh-agent.md").read_text(encoding="utf-8")
        self.assertIn("skv.locale", docs)
        self.assertIn(r"\\.\pipe\skv-<用户SID>", docs)
        self.assertIn("skv-shim refresh", docs)
        self.assertNotIn(r"\\.\pipe\skv-agent-<用户SID>", docs)
        connection_test = (
            ROOT / "src/skv-shim/tests/connection_unit.rs"
        ).read_text(encoding="utf-8")
        self.assertIn(r'format!(r"\\.\pipe\skv-{}"', connection_test)
        self.assertNotIn("skv-agent", connection_test)
        ssh_config_test = (
            ROOT / "src/skv-shim/tests/ssh_config.rs"
        ).read_text(encoding="utf-8")
        self.assertIn(r'expected_ssh_value(r"\\.\pipe\skv-")', ssh_config_test)
        self.assertNotIn("skv-agent", ssh_config_test)
        locale_test = (ROOT / "tests/console_locale.cjs").read_text(encoding="utf-8")
        self.assertIn("const preference = 'skv.locale';", locale_test)
        self.assertNotIn("skv-agent", locale_test)

    def test_locale_and_rust_cli_shim_tests(self):
        commands = [
            ["node", "tests/console_locale_unit.mjs"],
            ["cargo", "test", "--locked", "--manifest-path", "src/Cargo.toml",
             "-p", "skv-server", "--test", "clap_cli"],
            ["cargo", "test", "--locked", "--manifest-path", "src/Cargo.toml",
             "-p", "skv-shim", "--bin", "skv-shim", "--test", "connection_unit",
             "--test", "clap_cli", "--test", "ssh_config", "--test", "main_config"],
        ]
        for command in commands:
            with self.subTest(command=command):
                result = subprocess.run(
                    command, cwd=ROOT, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class DocumentationAndFixtures(unittest.TestCase):
    def test_readme_module_docs_and_script_text(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("# SKV", readme)
        self.assertIn("SSH Key Vault", readme)
        self.assertIn("一个支持远程签名的SSH密钥库", readme)
        self.assertIn("skv-0.1.0.pikg", readme)
        self.assertIn("dist/skv-0.1.0.pikg", readme)
        self.assertNotIn("skv-agent", readme)
        container = (ROOT / "tests/buckyos_container.sh").read_text(encoding="utf-8")
        self.assertIn("image=ghcr.io/wugren/skv-server:latest", container)
        self.assertIn("image=ghcr.io/wugren/skv-server:0.1.0", readme)
        docs = (ROOT / "docs/modules/ssh-agent.md").read_text(encoding="utf-8")
        self.assertIn("image=ghcr.io/wugren/skv-server:0.1.0", docs)
        self.assertIn("ghcr.io/wugren/skv-server:latest", docs)
        docs = (ROOT / "docs/modules/ssh-agent.md").read_text(encoding="utf-8")
        for needle in [
            "did:bns:skv.wugren",
            "--output skv-0.1.0.pikg",
            "dist/skv-0.1.0.pikg",
            "SSH Key Vault",
            "presentation",
            "10 种语言",
            "app_icon_url",
            "icon.svg",
            "presentation.icons",
            "skv.locale",
            "skv-shim refresh",
        ]:
            self.assertIn(needle, docs)
        self.assertNotIn("did:bns:skv-agent.wugren", docs)
        baseline = (ROOT / "docs/远程签名SSH-Agent实现方案.md").read_text(encoding="utf-8")
        self.assertIn(r"\\.\pipe\skv-<用户SID>", baseline)
        self.assertNotIn(r"\\.\pipe\skv-agent", baseline)
        self.assertIn("SKV", pack_app.__doc__)
        self.assertIn("SKV", publish_app.__doc__)
        self.assertNotIn("skv-agent", pack_app.__doc__)
        self.assertNotIn("skv-agent", publish_app.__doc__)

    def test_buckyos_fixtures_and_preserved_boundaries(self):
        for name in ("buckyos_container.sh", "buckyos_service.mjs"):
            body = (ROOT / "tests" / name).read_text(encoding="utf-8")
            self.assertIn("did:bns:skv.skvtest", body, name)
            self.assertIn("skv.skvtest.bns.did", body, name)
            self.assertNotIn("skv-agent.skvtest", body, name)
        platform = (ROOT / "tests/console_locale_platform.cjs").read_text(encoding="utf-8")
        self.assertIn("skv.skvtest.bns.did", platform)
        self.assertIn("const preference = 'skv.locale';", platform)
        self.assertNotIn("skv-agent.skvtest", platform)
        cargo = (ROOT / "src/Cargo.toml").read_text(encoding="utf-8")
        self.assertIn('"skv-server"', cargo)
        self.assertIn('"skv-shim"', cargo)
        workflow = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        self.assertIn("skv-server", workflow)
        self.assertIn("skv-shim", workflow)
        installer = (ROOT / "packaging/windows/install.iss").read_text(encoding="utf-8")
        self.assertIn("AppName=skv-shim", installer)
        project = json.loads((ROOT / "dapp_meta/pikg.json").read_text(encoding="utf-8"))
        self.assertEqual(project["pikg_file"], "skv-1.0.1.pikg")


class DocumentationExamples(unittest.TestCase):
    def test_documented_examples(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        docs = (ROOT / "docs/modules/ssh-agent.md").read_text(encoding="utf-8")
        for text in (readme, docs):
            self.assertIn("python scripts/pack_app.py", text)
            self.assertIn("python scripts/publish_app.py", text)
            self.assertIn("python scripts/publish_app.py --zone zone.example.com", text)
            self.assertIn("dist/skv-0.1.0.pikg", text)
        self.assertIn("did:bns:skv.wugren", docs)
        self.assertIn("--output skv-0.1.0.pikg", docs)
        self.assertIn("SSH Key Vault", readme)
        self.assertIn("skv-0.1.0.pikg", readme)


if __name__ == "__main__":
    unittest.main()

"""Static smoke tests for the single-file management console prototype."""

from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
import unittest


CONSOLE = Path(__file__).resolve().parents[1] / "docs" / "ssh-agent-console.html"


class ConsoleMarkup(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids = Counter()
        self.title = []
        self.scripts = []
        self.script_sources = []
        self.in_title = False
        self.script = None

    def handle_starttag(self, tag, attrs) -> None:
        attributes = dict(attrs)
        if attributes.get("id"):
            self.ids[attributes["id"]] += 1
        if tag == "title":
            self.in_title = True
        elif tag == "script":
            self.script = []
            if "src" in attributes:
                self.script_sources.append(attributes["src"])

    def handle_endtag(self, tag) -> None:
        if tag == "title":
            self.in_title = False
        elif tag == "script" and self.script is not None:
            self.scripts.append("".join(self.script))
            self.script = None

    def handle_data(self, data) -> None:
        if self.in_title:
            self.title.append(data)
        if self.script is not None:
            self.script.append(data)


class ConsoleSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.page = ConsoleMarkup()
        cls.page.feed(CONSOLE.read_text(encoding="utf-8"))
        cls.page.close()

    def test_page_has_a_title(self) -> None:
        self.assertTrue("".join(self.page.title).strip())

    def test_required_mount_points_are_unique(self) -> None:
        for element_id in ("nav", "view", "authLayer", "toastHost"):
            with self.subTest(element_id=element_id):
                self.assertEqual(1, self.page.ids[element_id])

    def test_prototype_keeps_its_script_inline(self) -> None:
        self.assertEqual([], self.page.script_sources)
        self.assertTrue(any(script.strip() for script in self.page.scripts))


if __name__ == "__main__":
    unittest.main()

"""The article validator, and that every entry in the source list is a proper one."""

import re
import unittest

import support
from newsfeed.classify import PRODUCTS
from newsfeed.model import GROUPS, HARD_CUT_DAYS, KINDS, validate
from newsfeed.pipeline import list_sources
from newsfeed.sources import SOURCES
from newsfeed.text import MAX_LINK_LENGTH

GOOD = {
    "title": "A title",
    "link": "https://example.com/1",
    "published": "2026-12-18T09:30:00+00:00",
    "summary": "A summary.",
    "kind": "post",
    "source": "Example feed",
    "source_id": "example",
    "source_group": "Research blogs",
    "vendor": "Example",
    "products": [{"id": "sentinel", "name": "Microsoft Sentinel", "score": 10}],
}


class Validate(unittest.TestCase):
    def test_a_good_article(self):
        self.assertEqual(validate(GOOD), [])
        grouped = GOOD | {
            "date_only": True,
            "updated": "2026-12-19T00:00:00+00:00",
            "first_seen": "2026-12-19T00:00:00+00:00",
            "cves": ["CVE-2026-100001", "CVE-2026-9999"],
            "children": [
                {
                    "title": "One",
                    "link": "https://example.com/a",
                    "ref": "https://example.com/b",
                }
            ],
            "counts": {"entries": 6},
            "body": "Text",
            "links": [
                {"label": "One", "url": "http://example.com/"},
                {"label": "Two", "url": "HTTPS://example.com/"},
            ],
        }
        self.assertEqual(validate(grouped), [])

    def test_each_wrong_field_is_named(self):
        child = {"title": "One", "link": "https://example.com/a"}
        for field, values in {
            "title": ["", None, 5, "x" * 301],
            "link": [
                "",
                "http://example.com/1",
                "javascript:alert(1)",
                "https://",
                "https://e x",
                f"https://example.com/{'x' * MAX_LINK_LENGTH}",
                None,
            ],
            "published": [
                "",
                "yesterday",
                "2026-12-18",
                "2026-12-18T09:30:00",
                "2026-12-18T09:30:00+01:00",
                20261218,
                None,
            ],
            "summary": [None, "x" * 301, ["a"]],
            "kind": ["news", "", None, []],
            "source_group": ["Official Microsoft", None, {}],
            "source_id": ["", None],
            "vendor": ["", 1],
            "products": [
                [],
                None,
                [{"id": "splunk-security"}],
                ["sentinel"],
                "sentinel",
            ],
            "date_only": [False, "yes"],
            "updated": ["2026-12-18"],
            "first_seen": ["now"],
            "cves": [
                [],
                ["cve-2026-1234"],
                ["CVE-2026-2000", "CVE-2026-1000"],
                ["CVE-2026-1000"] * 2,
                [f"CVE-2026-{n}" for n in range(1000, 1041)],
                [1],
            ],
            "children": [
                [],
                [child] * 41,
                [{"title": "One"}],
                [child | {"link": "http://example.com"}],
                [child | {"ref": "x"}],
                [child | {"more": "x"}],
                ["One"],
                "One",
            ],
            "counts": [{}, {"entries": "6"}, {"entries": True}, {"entries": 1.5}, [6]],
            "body": ["", 1],
            "links": [
                [{"url": "javascript:alert(1)"}],
                [{"url": f"https://example.com/{'x' * MAX_LINK_LENGTH}"}],
                [{}],
                ["x"],
                "x",
            ],
        }.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    self.assertEqual(validate(GOOD | {field: value}), [field])

    def test_a_missing_field_is_named(self):
        for field in GOOD:
            with self.subTest(field=field):
                self.assertEqual(
                    validate({k: v for k, v in GOOD.items() if k != field}), [field]
                )


class SourceList(unittest.TestCase):
    def test_ids_are_unique_and_snake_case(self):
        ids = [source.id for source in SOURCES]
        self.assertEqual(len(ids), len(set(ids)))
        for source_id in ids:
            self.assertRegex(source_id, r"^[a-z][a-z0-9_]*$")

    def test_every_entry_is_complete(self):
        for source in SOURCES:
            with self.subTest(source=source.id):
                self.assertIn(source.kind, KINDS)
                self.assertIn(source.group, GROUPS)
                if source.product is not None:
                    self.assertIn(source.product, PRODUCTS)
                self.assertRegex(source.url, r"^https://")
                self.assertRegex(source.home, r"^https://")
                self.assertRegex(source.terms_url, r"^https://")
                self.assertTrue(source.name and source.vendor and source.terms)
                self.assertTrue(0 < source.window_days <= HARD_CUT_DAYS)
                self.assertGreater(source.max_entries, 0)
                self.assertGreater(source.pages, 0)

    def test_the_home_page_is_a_page_and_not_the_feed(self):
        for source in SOURCES:
            with self.subTest(source=source.id):
                self.assertNotEqual(source.home, source.url)
                self.assertNotRegex(
                    source.home, r"(?i)\.(xml|json|rss|atom|csv)$|/rss|//api\."
                )

    def test_every_list_is_a_tuple_of_patterns_that_compile(self):
        # A single string where a tuple belongs would be read one letter at a time.
        for source in SOURCES:
            with self.subTest(source=source.id):
                for field in (
                    "include_categories",
                    "exclude_categories",
                    "drop_titles",
                    "keep_titles",
                ):
                    self.assertIsInstance(getattr(source, field), tuple)
                for pattern in source.drop_titles + source.keep_titles:
                    re.compile(pattern)


class Terms(unittest.TestCase):
    def test_the_page_shows_the_name_of_the_terms_and_no_notes(self):
        for source in SOURCES:
            with self.subTest(source.id):
                self.assertLessEqual(len(source.terms), 40)
                self.assertNotRegex(source.terms, r"no re|personal|feed|robots|: ")


class ReadmeTable(unittest.TestCase):
    def test_the_table_has_a_row_for_every_source(self):
        table = list_sources().splitlines()
        self.assertEqual(len(table), len(SOURCES) + 2)
        self.assertEqual({row.count(" | ") for row in table if "---" not in row}, {6})
        for source, row in zip(SOURCES, table[2:], strict=True):
            self.assertIn(f"[{source.name}]({source.home})", row)
            self.assertIn(f"`{source.id}`", row)
            self.assertIn(KINDS[source.kind], row)

    def test_the_readme_has_the_same_table(self):
        readme = (support.ROOT / "README.md").read_text(encoding="utf-8")
        start, end = "<!-- sources:start -->", "<!-- sources:end -->"
        self.assertEqual((readme.count(start), readme.count(end)), (1, 1))
        table = readme.split(start)[1].split(end)[0].strip()
        self.assertEqual(
            table,
            list_sources(),
            "run scripts/fetch_feeds.py --list-sources and paste the table",
        )


if __name__ == "__main__":
    unittest.main()

"""CVE ids, the KEV and EPSS tables, and what is kept when one of them cannot be read."""

import contextlib
import gzip
import io
import json
import os
import unittest
from datetime import timedelta
from unittest import mock

import support
from newsfeed import enrich
from newsfeed.http import Fetched
from newsfeed.model import EPSS_URL, KEV_MIRROR_URL, KEV_URL, SourceError

KEV = support.fixture("enrich_kev.json")
EPSS = gzip.compress(support.fixture("enrich_epss.csv"))


def article(number=1, **fields):
    return {
        "title": f"Item {number}",
        "link": f"https://example.com/{number}",
        "published": "2026-12-20T09:00:00+00:00",
        "summary": "",
    } | fields


def run(articles, pages=None, **options):
    """enrich() on made-up downloads: the blocks, what it printed and what it asked for."""
    pages = {KEV_URL: KEV, EPSS_URL: EPSS} if pages is None else pages
    ctx = support.make_ctx(pages, **options)
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        blocks = enrich.enrich(articles, ctx)
    return blocks, printed.getvalue(), ctx


class CveIds(unittest.TestCase):
    def test_every_place_an_article_can_name_one(self):
        item = article(
            title="cve-2026-0001 in a title",
            summary="CVE-2026-0002",
            _text="cut from the page: CVE-2026-145930, CVE-2026-0001",
            body="CVE-2026-0003",
            children=[{"title": "CVE-2026-0004 One", "link": "https://example.com/c"}],
        )
        run([item])
        self.assertEqual(
            item["cves"],
            [
                "CVE-2026-0001",
                "CVE-2026-0002",
                "CVE-2026-0003",
                "CVE-2026-0004",
                "CVE-2026-145930",
            ],
        )

    def test_an_article_that_names_none_has_no_list(self):
        item = article(summary="CVE-2026-12 is too short to be one")
        run([item])
        self.assertNotIn("cves", item)

    def test_a_carried_article_keeps_the_ids_its_whole_text_gave(self):
        item = article(cves=["CVE-2026-7001"], summary="CVE-2026-0002")
        run([item])
        self.assertEqual(item["cves"], ["CVE-2026-0002", "CVE-2026-7001"])

    def test_a_long_list_keeps_the_exploited_ids_and_then_the_newest(self):
        many = " ".join(f"CVE-2024-{number}" for number in range(9000, 9060))
        item = article(_text=f"CVE-2019-0003 {many} CVE-2024-10000")
        run([item])
        self.assertEqual(len(item["cves"]), 40)
        self.assertEqual(item["cves"], sorted(item["cves"]))
        self.assertIn("CVE-2019-0003", item["cves"])
        self.assertIn("CVE-2024-10000", item["cves"])
        self.assertIn("CVE-2024-9059", item["cves"])
        self.assertNotIn("CVE-2024-9000", item["cves"])


class Tables(unittest.TestCase):
    def setUp(self):
        self.blocks, self.printed, self.ctx = run(
            [
                article(1, title="CVE-2019-0003 and CVE-2026-7001"),
                article(2, title="CVE-2019-0003 and CVE-2026-0009"),
            ]
        )

    def test_one_row_for_each_id_named_or_added_lately(self):
        self.assertEqual(
            self.blocks["cves"],
            {
                "CVE-2019-0003": {
                    "kev": "2021-11-03",
                    "due": "2022-05-03",
                    "ransomware": True,
                    "epss": 0.9432,
                    "pct": 0.9999,
                },
                "CVE-2026-0009": {},
                "CVE-2026-7001": {"epss": 0.0, "pct": 0.01},
                "CVE-2026-900001": {
                    "kev": "2026-12-23",
                    "due": "2026-12-26",
                    "ransomware": False,
                    "epss": 0.9877,
                    "pct": 0.9996,
                },
                "CVE-2026-90002": {
                    "kev": "2026-10-01",
                    "due": "2026-10-22",
                    "ransomware": True,
                    "epss": 0.5,
                    "pct": 0.98,
                },
                "CVE-2026-90004": {"kev": "2026-12-24", "ransomware": False},
            },
        )
        self.assertEqual(list(self.blocks["cves"]), sorted(self.blocks["cves"]))

    def test_the_kev_block(self):
        kev = self.blocks["kev"]
        self.assertEqual(
            (kev["version"], kev["count"], kev["status"]), ("2026.12.23", 4, "ok")
        )
        self.assertEqual(
            [item["id"] for item in kev["recent"]],
            ["CVE-2026-90004", "CVE-2026-900001", "CVE-2026-90002"],
        )
        self.assertEqual(
            kev["recent"][1],
            {
                "id": "CVE-2026-900001",
                "vendor": "Contoso",
                "product": "Mail & Calendar",
                "name": "Contoso Mail & Calendar Command Injection Vulnerability",
                "added": "2026-12-23",
                "due": "2026-12-26",
                "ransomware": False,
            },
        )

    def test_the_epss_block(self):
        self.assertEqual(
            self.blocks["epss"],
            {"date": "2026-12-24", "model": "v2026.06.15", "status": "ok"},
        )

    def test_each_table_is_downloaded_once_even_when_a_source_wants_it_too(self):
        self.ctx.fetch(KEV_URL)
        self.assertEqual(self.ctx.asked, [KEV_URL, EPSS_URL])

    def test_the_log_names_the_version_and_the_date(self):
        self.assertIn(
            "CVE ids: 6, 4 in the KEV catalogue 2026.12.23, "
            "4 with an EPSS score of 2026-12-24",
            self.printed,
        )

    def test_an_addition_of_1_october_is_recent_until_30_december(self):
        for days, there in ((5, True), (6, False)):
            with self.subTest(days=days):
                now = support.NOW + timedelta(days=days)
                blocks, _, _ = run([], now=now)
                ids = [item["id"] for item in blocks["kev"]["recent"]]
                self.assertEqual("CVE-2026-90002" in ids, there)


class OneBadRow(unittest.TestCase):
    def catalogue(self, **row):
        listed = json.loads(KEV)
        listed["vulnerabilities"].append(row)
        return run([], {KEV_URL: json.dumps(listed), EPSS_URL: EPSS})

    def test_it_costs_only_itself(self):
        for row in ({}, {"cveID": None}, {"cveID": "CVE-2026-90009"}, {"cveID": "x"}):
            with self.subTest(row=row):
                blocks, _, _ = self.catalogue(**row)
                self.assertEqual(blocks["kev"]["status"], "ok")
                self.assertEqual(blocks["kev"]["count"], 4)

    def test_an_addition_dated_in_the_future_is_not_news(self):
        for day, there in (("2026-12-26", True), ("2027-12-20", False)):
            with self.subTest(day=day):
                blocks, _, _ = self.catalogue(cveID="CVE-2026-90009", dateAdded=day)
                ids = [item["id"] for item in blocks["kev"]["recent"]]
                self.assertEqual("CVE-2026-90009" in ids, there)

    def test_the_version_is_printed_as_safely_as_a_title(self):
        listed = json.loads(KEV) | {"catalogVersion": "##[error]made up ::notice::x"}
        _, printed, _ = run([], {KEV_URL: json.dumps(listed), EPSS_URL: EPSS})
        self.assertNotIn("##[", printed)
        self.assertNotIn("::", printed)


class Failures(unittest.TestCase):
    def setUp(self):
        first = [article(1, title="CVE-2019-0003")]
        blocks, _, _ = run(first)
        self.previous = json.loads(json.dumps(blocks | {"articles": first}))

    def later(self, pages, *articles, days=1):
        blocks, printed, _ = run(
            list(articles),
            pages,
            previous=self.previous,
            now=support.NOW + timedelta(days=days),
        )
        return blocks, printed

    def test_no_kev_keeps_the_marks_and_takes_new_scores(self):
        self.previous["cves"]["CVE-2019-0003"]["epss"] = 0.1
        blocks, printed = self.later(
            {EPSS_URL: EPSS}, article(1, title="CVE-2019-0003")
        )
        self.assertEqual(blocks["cves"]["CVE-2019-0003"]["kev"], "2021-11-03")
        self.assertEqual(blocks["cves"]["CVE-2019-0003"]["epss"], 0.9432)
        self.assertEqual(blocks["kev"], self.previous["kev"] | {"status": "error"})
        self.assertEqual(blocks["epss"]["status"], "ok")
        self.assertIn("kev table: HTTP 404.", printed)

    def test_no_epss_keeps_the_scores_and_their_date(self):
        blocks, _ = self.later({KEV_URL: KEV}, article(1, title="CVE-2019-0003"))
        self.assertEqual(blocks["cves"], self.previous["cves"])
        self.assertEqual(blocks["kev"]["status"], "ok")
        self.assertEqual(
            blocks["epss"],
            {"date": "2026-12-24", "model": "v2026.06.15", "status": "error"},
        )

    def test_the_run_carries_a_warning_for_each_table_and_only_in_actions(self):
        for actions, warnings in (("true", 2), ("", 0)):
            with (
                self.subTest(actions=actions),
                mock.patch.dict(os.environ, {"GITHUB_ACTIONS": actions}),
            ):
                _, printed, _ = run([article()], {})
                self.assertEqual(
                    printed.count("::warning title=Table not read::"), warnings
                )

    def test_kev_comes_from_the_mirror_when_cisa_does_not_answer(self):
        blocks, _, _ = run([article()], {KEV_MIRROR_URL: KEV, EPSS_URL: EPSS})
        self.assertEqual(blocks["kev"]["status"], "ok")

    def test_a_table_that_comes_back_is_ok_again(self):
        self.previous["kev"]["status"] = self.previous["epss"]["status"] = "error"
        blocks, _ = self.later(None)
        self.assertEqual(
            (blocks["kev"]["status"], blocks["epss"]["status"]), ("ok", "ok")
        )

    def test_kept_additions_still_age_out(self):
        blocks, _ = self.later({}, days=30)
        self.assertEqual(
            [item["id"] for item in blocks["kev"]["recent"]],
            ["CVE-2026-90004", "CVE-2026-900001"],
        )
        self.assertNotIn("CVE-2026-90002", blocks["cves"])

    def test_with_no_run_before_it_the_blocks_are_there_and_say_error(self):
        blocks, _, _ = run([article(title="CVE-2019-0003")], {})
        self.assertEqual(
            blocks,
            {
                "cves": {"CVE-2019-0003": {}},
                "kev": {"status": "error", "recent": []},
                "epss": {"status": "error"},
            },
        )

    def test_an_answer_that_is_not_the_table_is_a_failure(self):
        cut = EPSS[:-20]
        broken = {
            "kev": (
                b"<html>",
                b"[]",
                b"{}",
                b'{"vulnerabilities": 1}',
                b'{"vulnerabilities": [], "catalogVersion": "1"}',
                b'{"vulnerabilities": [1], "catalogVersion": "1"}',
                b'{"vulnerabilities":' + b"[" * 200_000,
            ),
            "epss": (
                b"",
                b"<html>",
                cut,
                EPSS[:40] + b"xxxx" + EPSS[44:],
                gzip.compress(b""),
                gzip.compress(b"cve,score\nCVE-2019-0003,1\n"),
                gzip.compress(b"#score_date:2026-12-24\ncve,epss,percentile\n"),
            ),
        }
        for name, bodies in broken.items():
            for body in bodies:
                with self.subTest(name=name, body=body[:30]):
                    pages = {KEV_URL: KEV, EPSS_URL: EPSS}
                    pages[KEV_URL if name == "kev" else EPSS_URL] = body
                    blocks, _ = self.later(pages, article(1, title="CVE-2019-0003"))
                    self.assertEqual(blocks[name]["status"], "error")
                    self.assertEqual(blocks["cves"], self.previous["cves"])


class EpssSize(unittest.TestCase):
    def test_the_download_is_asked_for_with_a_cap(self):
        asked = {}

        def fetcher(url, **options):
            asked[url] = options
            return Fetched(url, status=404, error="HTTP 404")

        ctx = support.make_ctx({})
        ctx._fetcher = fetcher
        with contextlib.redirect_stdout(io.StringIO()):
            enrich.load_epss(ctx, set())
        self.assertEqual(asked[EPSS_URL]["max_bytes"], enrich.EPSS_MAX_BYTES)

    def test_a_small_file_that_unpacks_to_a_huge_one_is_refused(self):
        for text in (b"CVE-2026-1234,0.1,0.2\n" * 5000, b"0" * 100_000):
            bomb = gzip.compress(
                b"#score_date:2026-12-24\ncve,epss,percentile\n" + text
            )
            self.assertLess(len(bomb), 2000)
            with (
                mock.patch.object(enrich, "EPSS_MAX_UNPACKED_BYTES", 50_000),
                self.assertRaisesRegex(SourceError, "50,000 bytes unpacked"),
            ):
                enrich.read_epss(bomb, set())


if __name__ == "__main__":
    unittest.main()

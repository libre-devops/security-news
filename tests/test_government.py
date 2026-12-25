"""CISA's KEV catalogue, its alerts and advisories, and the NCSC."""

import json
import time
import unittest

import support
from newsfeed import pipeline
from newsfeed.model import KEV_MIRROR_URL, KEV_URL
from newsfeed.sources import government

SOURCES = {source.id: source for source in government.SOURCES}
KEV = SOURCES["cisa_kev"]
CISA = SOURCES["cisa_security"]
NCSC = SOURCES["ncsc_security"]


def catalogue(*entries):
    """A catalogue of these entries, each with the fields the test does not name."""
    whole = [
        {
            "cveID": f"CVE-2026-{1000 + number}",
            "vendorProject": "Example",
            "product": f"Product {number}",
            "vulnerabilityName": f"Example Product {number} Vulnerability",
            "dateAdded": "2026-12-24",
            "dueDate": "2026-12-30",
            "knownRansomwareCampaignUse": "Unknown",
        }
        | entry
        for number, entry in enumerate(entries)
    ]
    return json.dumps({"catalogVersion": "2026.12.24", "vulnerabilities": whole})


class KevDays(unittest.TestCase):
    def setUp(self):
        self.articles, self.result = support.read(
            KEV, support.fixture("government_kev.json")
        )
        self.day = self.articles[0]

    def test_one_item_for_each_day_inside_the_window(self):
        self.assertEqual(
            [article["published"] for article in self.articles],
            ["2026-12-24T00:00:00+00:00", "2026-12-21T00:00:00+00:00"],
        )
        self.assertTrue(all(article["date_only"] for article in self.articles))
        self.assertEqual({article["kind"] for article in self.articles}, {"advisory"})
        self.assertEqual(self.result.dropped["window"], 1)
        self.assertEqual(self.result.dropped["no_date"], 1)
        self.assertEqual(self.result.read, 4)

    def test_the_title_names_three_products_and_counts_the_rest(self):
        # Ransomware first, then Microsoft, then as the catalogue has them.
        self.assertEqual(
            self.day["title"],
            "CISA adds 6 exploited vulnerabilities: Lantern Gateway, Example Server, "
            "Page Mill, and 2 more",
        )

    def test_the_summary_gives_the_count_the_first_due_date_and_ransomware(self):
        self.assertEqual(
            self.day["summary"],
            "6 vulnerabilities added to the KEV catalogue. Earliest due date for US federal "
            "agencies: 30 December 2026. Ransomware use is known for CVE-2026-200006.",
        )

    def test_a_day_with_one_entry_reads_as_one(self):
        self.assertEqual(
            self.articles[1]["title"],
            "CISA adds 1 exploited vulnerability: Lantern Gateway",
        )
        self.assertEqual(
            self.articles[1]["summary"],
            "1 vulnerability added to the KEV catalogue. Due date for US federal agencies: "
            "24 December 2026. No ransomware use is known.",
        )

    def test_every_entry_is_a_child_with_its_id_first(self):
        self.assertEqual(len(self.day["children"]), 6)
        self.assertEqual(
            self.day["children"][0],
            {
                "title": "CVE-2026-200006 Lantern Gateway Authentication Bypass Vulnerability",
                "link": "https://www.cve.org/CVERecord?id=CVE-2026-200006",
            },
        )

    def test_the_link_opens_the_catalogue_and_differs_from_day_to_day(self):
        self.assertEqual(
            [article["link"] for article in self.articles],
            [
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog#2026-12-24",
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog#2026-12-21",
            ],
        )


class KevWords(unittest.TestCase):
    def title(self, *entries):
        return support.read(KEV, catalogue(*entries))[0][0]["title"].split(": ")[1]

    def test_a_product_that_says_nothing_alone_gets_its_vendor(self):
        for vendor, product, expected in (
            ("Drupal", "Core", "Drupal Core"),
            ("Linux", "Kernel", "Linux Kernel"),
            ("Orchard", "Multiple Products", "Orchard products"),
            ("Orchard", "Multiple Firewalls", "Orchard Multiple Firewalls"),
            ("Orchard", "", "Orchard"),
            ("Orchard", "Core Mill", "Core Mill"),
        ):
            with self.subTest(product=product):
                self.assertEqual(
                    self.title({"vendorProject": vendor, "product": product}), expected
                )

    def test_three_products_are_all_named(self):
        self.assertEqual(self.title({}, {}, {}), "Product 0, Product 1, Product 2")

    def test_a_name_that_holds_another_stands_for_both(self):
        for products, expected in (
            (("Kettle", "Kettle and Teapot", "Saucer"), "Kettle and Teapot, Saucer"),
            (("Saucer", "Cup, Kettle and Teapot", "Cup"), None),
            (("Windows", "Windows Server"), "Windows, Windows Server"),
            (("Bread and Butter", "Butter Dish"), "Bread and Butter, Butter Dish"),
        ):
            with self.subTest(products=products):
                title = self.title(*({"product": product} for product in products))
                self.assertEqual(title, expected or "Saucer, Cup, Kettle and Teapot")

    def test_the_rest_does_not_run_into_a_name_with_an_and(self):
        names = ("Cup", "Saucer", "Kettle and Teapot", "Spoon")
        self.assertEqual(
            self.title(*({"product": name} for name in names)),
            "Cup, Saucer, Kettle and Teapot, and 1 more",
        )

    def test_a_long_product_name_is_cut(self):
        self.assertLessEqual(len(self.title({"product": "Long name " * 20})), 60)

    def test_many_ransomware_entries_are_counted(self):
        known = {"knownRansomwareCampaignUse": "Known"}
        articles, _ = support.read(KEV, catalogue(known, known, known, known, {}))
        self.assertIn("Ransomware use is known for 4 of them.", articles[0]["summary"])

    def test_a_missing_due_date_is_left_out(self):
        articles, _ = support.read(KEV, catalogue({"dueDate": ""}))
        self.assertEqual(
            articles[0]["summary"],
            "1 vulnerability added to the KEV catalogue. No ransomware use is known.",
        )


class KevDownload(unittest.TestCase):
    def test_the_mirror_is_read_only_when_cisa_fails(self):
        body = catalogue({})
        for pages, asked in (
            ({KEV_URL: body}, [KEV_URL]),
            (
                {KEV_MIRROR_URL: body},
                [KEV_URL, KEV_MIRROR_URL],
            ),
        ):
            with self.subTest(asked=asked):
                ctx = support.make_ctx(pages)
                self.assertEqual(len(pipeline.run_source(KEV, ctx)), 1)
                self.assertEqual(ctx.asked, asked)
                self.assertEqual(ctx.results["cisa_kev"].http_status, 200)

    def test_both_failing_is_an_error(self):
        articles, result = support.read(KEV, {})
        self.assertEqual((articles, result.status), ([], "error"))
        self.assertEqual(result.detail, "HTTP 404")

    def test_an_answer_that_is_not_the_catalogue(self):
        for body, status in (
            ("<html></html>", "error"),
            ("[]", "error"),
            ('{"vulnerabilities": {}}', "error"),
            ('{"vulnerabilities": []}', "empty"),
        ):
            with self.subTest(body=body):
                self.assertEqual(support.read(KEV, body)[1].status, status)

    def test_an_entry_that_is_not_one_is_counted_and_dropped(self):
        listed = json.loads(catalogue({}, {"cveID": "CVE-1"}, {"cveID": None}))
        listed["vulnerabilities"].append("text")
        articles, result = support.read(KEV, json.dumps(listed))
        self.assertEqual(len(articles[0]["children"]), 1)
        self.assertEqual(result.dropped["invalid"], 3)


class CisaAdvisories(unittest.TestCase):
    def setUp(self):
        self.pages = {
            CISA.url: support.fixture("government_cisa_alerts.xml"),
            government.CISA_ADVISORIES_URL: support.fixture(
                "government_cisa_advisories.xml"
            ),
        }
        self.articles, self.result = support.read(CISA, self.pages)

    def test_both_feeds_without_the_kev_notices_and_the_industrial_ones(self):
        self.assertEqual(
            [article["title"] for article in self.articles],
            [
                "Made-up Fault in Example Server Needs Patching",
                "#StopRansomware: Made-up Badger Ransomware",
                "A Made-up Report With No Table",
            ],
        )
        self.assertEqual(self.result.read, 6)
        self.assertEqual(self.result.dropped["filter"], 3)

    def test_noon_is_how_the_feed_leaves_the_time_out(self):
        self.assertEqual(self.articles[0]["published"], "2026-12-10T00:00:00+00:00")
        self.assertTrue(self.articles[0]["date_only"])
        self.assertEqual(self.articles[2]["published"], "2026-12-02T01:18:07+00:00")
        self.assertNotIn("date_only", self.articles[2])

    def test_the_summary_starts_below_the_notices_and_the_table(self):
        self.assertTrue(
            self.articles[0]["summary"].startswith(
                "Example Server has a made-up fault, CVE-2026-300001."
            )
        )
        self.assertTrue(
            self.articles[1]["summary"].startswith("Badger is a made-up group")
        )
        self.assertTrue(self.articles[1]["body"].startswith("Badger is a made-up"))

    def test_the_dates_in_the_text_win_over_the_draft_date(self):
        self.assertEqual(self.articles[1]["published"], "2026-12-08T00:00:00+00:00")
        self.assertEqual(self.articles[1]["updated"], "2026-12-15T00:00:00+00:00")
        self.assertEqual(self.articles[0]["updated"], "2026-12-14T00:00:00+00:00")

    def test_an_id_named_only_in_an_update_notice_is_kept_for_the_marks(self):
        self.assertIn("CVE-2026-300002", self.articles[0]["_text"])

    def test_a_run_of_no_break_spaces_does_not_hold_the_run(self):
        # The feed has thousands of them. The time once doubled with each one in a row, so 34
        # behind "Purpose" were longer than the job may take.
        when = "Thu, 10 Dec 2026 12:00:00 +0000"
        for space in ("\u00a0", "&amp;nbsp;", " "):
            text = f"&lt;p&gt;Purpose{space * 200}x&lt;/p&gt;"
            alerts = support.rss(("Alert", "https://www.cisa.gov/a", when, text))
            started = time.monotonic()
            articles, _ = support.read(CISA, self.pages | {CISA.url: alerts})
            self.assertLess(time.monotonic() - started, 5)
            self.assertEqual(articles[0]["summary"], "Purpose x")

    def test_one_feed_missing_is_an_error(self):
        for missing in self.pages:
            with self.subTest(missing=missing):
                pages = {
                    url: page for url, page in self.pages.items() if url != missing
                }
                self.assertEqual(support.read(CISA, pages)[1].status, "error")


class Ncsc(unittest.TestCase):
    def test_kind_and_category_come_from_the_address(self):
        site = "https://www.ncsc.gov.uk"
        date = "Wed, 16 Dec 2026 12:00:00 +0000"
        paths = {
            "report/made-up-threat": ("advisory", "Reports"),
            "news/made-up-fault": ("post", "News"),
            "blogs/made-up-post": ("post", "Blogs"),
            "guidance/made-up-advice": ("post", "Guidance"),
            "speech/made-up-talk": ("post", "Posts"),
        }
        feed = support.rss(
            *((path, f"{site}/{path}", date, "One sentence.") for path in paths)
        )
        articles, _ = support.read(NCSC, feed)
        self.assertEqual(
            {a["title"]: (a["kind"], a["source_category"]) for a in articles}, paths
        )
        for article in articles:
            self.assertEqual(article["published"], "2026-12-16T00:00:00+00:00")
            self.assertTrue(article["date_only"])

    def test_a_news_item_that_names_a_cve_is_an_advisory(self):
        date = "Wed, 16 Dec 2026 12:00:00 +0000"
        named = "Update now to fix CVE-2026-300001."
        feed = support.rss(
            ("Alert", "https://www.ncsc.gov.uk/news/a", date, named),
            ("CVE-2026-300002 in use", "https://www.ncsc.gov.uk/news/b", date),
            ("Opinion", "https://www.ncsc.gov.uk/blogs/c", date, named),
            ("Award", "https://www.ncsc.gov.uk/news/d", date, "A made-up award."),
        )
        articles, _ = support.read(NCSC, feed)
        self.assertEqual(
            {a["title"]: (a["kind"], a["source_category"]) for a in articles},
            {
                "Alert": ("advisory", "News"),
                "CVE-2026-300002 in use": ("advisory", "News"),
                "Opinion": ("post", "Blogs"),
                "Award": ("post", "News"),
            },
        )

    def test_a_real_time_is_kept(self):
        feed = support.rss(
            ("A", "https://www.ncsc.gov.uk/news/a", "Wed, 16 Dec 2026 09:30:00 +0000")
        )
        article = support.read(NCSC, feed)[0][0]
        self.assertEqual(article["published"], "2026-12-16T09:30:00+00:00")
        self.assertNotIn("date_only", article)

    def test_an_entry_with_no_date_is_dropped(self):
        feed = support.rss(
            ("A", "https://www.ncsc.gov.uk/news/a", "Wed, 16 Dec 2026 09:30:00 +0000"),
            ("B", "https://www.ncsc.gov.uk/news/b", ""),
        )
        articles, result = support.read(NCSC, feed)
        self.assertEqual([a["title"] for a in articles], ["A"])
        self.assertEqual(result.dropped["no_date"], 1)


if __name__ == "__main__":
    unittest.main()

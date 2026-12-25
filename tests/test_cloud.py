"""The AWS, Google Cloud and HashiCorp bulletins."""

import unittest

import support
from newsfeed.sources import SOURCES as ALL_SOURCES
from newsfeed.sources import cloud

SOURCES = {source.id: source for source in cloud.SOURCES}
AWS = SOURCES["aws_security"]
GCP = SOURCES["gcp_security"]
HASHICORP = cloud.HASHICORP


class GoogleCloud(unittest.TestCase):
    def setUp(self):
        self.articles, self.result = support.read(GCP, support.fixture("cloud_gcp.xml"))

    def test_the_address_has_no_tracking_parameter(self):
        self.assertNotIn("?", GCP.url)

    def test_the_dates_come_from_the_text(self):
        self.assertEqual(
            [article["published"][:10] for article in self.articles],
            ["2026-12-21", "2026-12-10", "2026-12-08"],
        )
        self.assertTrue(all(article["date_only"] for article in self.articles))

    def test_a_bulletin_with_no_date_is_dropped_and_not_given_the_stamp(self):
        self.assertEqual(self.result.dropped["no_date"], 1)

    def test_the_title_is_the_number_and_the_first_sentence(self):
        self.assertEqual(
            self.articles[0]["title"],
            "GCP-2026-904: A made-up vulnerability (CVE-2026-400001) affects Teapot.js 26 "
            "versions earlier than 26.15.1",
        )

    def test_the_summary_goes_on_from_the_title(self):
        self.assertEqual(
            self.articles[0]["summary"],
            "Severity: High. An attacker could pour the tea. These products are affected: "
            "Kettle Run, Kettle Engine. Use the made-up update.",
        )

    def test_an_id_in_the_notes_is_kept_for_the_marks(self):
        self.assertIn("CVE-2026-400002", self.articles[0]["_text"])

    def test_what_changed_since_is_a_date_and_not_the_title(self):
        article = self.articles[1]
        self.assertEqual(article["updated"], "2026-12-20T00:00:00+00:00")
        self.assertNotIn("updated", self.articles[0])
        self.assertEqual(
            article["title"],
            "GCP-2026-903: Several made-up faults were found in Example Kettle",
        )
        self.assertIn("EXSA-2026-0001", article["summary"])
        self.assertNotIn("Update:", article["summary"])

    def test_a_title_too_long_to_read_is_cut_and_the_summary_has_it_whole(self):
        article = self.articles[2]
        self.assertLessEqual(len(article["title"]), cloud.MAX_GCP_TITLE_LENGTH)
        self.assertTrue(article["title"].endswith("..."))
        self.assertTrue(
            article["summary"].startswith(
                "Severity: Medium. A made-up vulnerability was discovered in the kettle"
            )
        )

    def test_the_table_header_is_nowhere(self):
        for article in self.articles:
            for field in ("title", "summary"):
                self.assertNotIn("Description", article[field])
                self.assertNotIn("Notes", article[field])


class GoogleCloudWords(unittest.TestCase):
    def test_a_bulletin_with_no_table(self):
        html = "<p><strong>Published:</strong> 2026-12-01</p><h3>Description</h3><p>One. Two.</p>"
        self.assertEqual(cloud._gcp_words("GCP-1", html), ("GCP-1: One", "Two.", None))

    def test_a_bulletin_with_no_text(self):
        html = "<p><strong>Published:</strong> 2026-12-01</p>"
        self.assertEqual(cloud._gcp_words("GCP-1", html), ("GCP-1", "", None))

    def test_a_stop_inside_a_name_does_not_end_the_sentence(self):
        for text, first in (
            ("Node.js 26.15 is old. Next.", "Node.js 26.15 is old."),
            ("A host, e.g. A or B, fails. Next.", "A host, e.g. A or B, fails."),
            ("The U.S. Region fails. Next.", "The U.S. Region fails."),
            ("No stop at the end", "No stop at the end"),
        ):
            with self.subTest(text=text):
                self.assertEqual(cloud._sentence(text), first)


class Aws(unittest.TestCase):
    def test_the_lines_round_the_text_are_gone(self):
        articles, _ = support.read(AWS, support.fixture("cloud_aws.xml"))
        self.assertEqual(
            [(article["title"], article["summary"]) for article in articles],
            [
                (
                    "Issue with Made-up Kettle (CVE-2026-500001)",
                    "We identified CVE-2026-500001, a made-up issue in Kettle. "
                    "Impacted versions: < 1.2.0",
                ),
                ("A made-up bulletin in some other form", "Only one paragraph."),
            ],
        )
        self.assertEqual(articles[0]["author"], "Amazon Web Services")

    def test_ten_at_most(self):
        feed = support.rss(
            *(
                (f"Bulletin {n}", f"https://aws.amazon.com/{n}", "18 Dec 2026", "Text")
                for n in range(12)
            )
        )
        articles, result = support.read(AWS, feed)
        self.assertEqual((len(articles), result.dropped["cap"]), (10, 2))


class HashiCorp(unittest.TestCase):
    def test_it_is_not_read_while_the_forum_forbids_it(self):
        self.assertNotIn(HASHICORP.id, {source.id for source in ALL_SOURCES})

    def test_only_bulletins_from_the_paragraph_that_says_what_is_wrong(self):
        site = "https://discuss.hashicorp.com/t"
        text = (
            "<![CDATA[<p><strong>Bulletin ID:</strong> HCSEC-2026-90</p>"
            "<p><strong>Affected Products / Versions:</strong> Kettle 1.0.</p>"
            "<p><strong>Summary</strong></p><p>Kettle boils over.</p>]]>"
        )
        feed = support.rss(
            (
                "HCSEC-2026-90 - Kettle may boil over (Updated: December 17, 2026)",
                f"{site}/90",
                "Mon, 07 Dec 2026 18:51:49 +0000",
                text,
            ),
            ("Hello", f"{site}/1", "Mon, 07 Dec 2026 18:51:49 +0000", "A question"),
        )
        articles, result = support.read(HASHICORP, feed)
        self.assertEqual(result.dropped["filter"], 1)
        self.assertEqual(len(articles), 1)
        self.assertEqual(articles[0]["title"], "HCSEC-2026-90 - Kettle may boil over")
        self.assertEqual(articles[0]["summary"], "Kettle boils over.")
        self.assertEqual(articles[0]["updated"], "2026-12-17T00:00:00+00:00")
        self.assertNotIn("body", articles[0])


if __name__ == "__main__":
    unittest.main()

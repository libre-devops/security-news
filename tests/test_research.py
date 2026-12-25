"""The research blogs: a short summary from the feed's own opening, and never the post."""

import json
import time
import unittest
from html import escape

import support
from newsfeed import http
from newsfeed.sources.research import SOURCES, first_sentences, research_posts

BY_ID = {source.id: source for source in SOURCES}
SENTENCE = "The intruder came back on the second day and copied the vault. "


def post(description, **fields):
    """One made-up post, as a feed that puts its whole text in the description."""
    item = {
        "title": "A made-up intrusion",
        "link": "https://research.example/post",
        "author": "",
    } | fields
    return (
        '<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><channel>'
        "<title>Example research</title><item>"
        f"<title>{item['title']}</title><link>{item['link']}</link>"
        f"<dc:creator>{item['author']}</dc:creator>"
        "<pubDate>Thu, 10 Dec 2026 10:00:00 +0000</pubDate>"
        f"<description><![CDATA[{description}]]></description>"
        "</item></channel></rss>"
    ).encode()


def read_one(source, description, **fields):
    articles, _ = support.read(source, post(description, **fields))
    return articles[0]


class SourceList(unittest.TestCase):
    def test_every_blog_follows_the_same_rules(self):
        for source in SOURCES:
            with self.subTest(source.id):
                self.assertEqual(source.group, "Research blogs")
                self.assertEqual(source.kind, "research")
                self.assertEqual(source.window_days, 90)
                self.assertEqual(
                    source.max_entries, 10 if source.id == "cisco_talos" else 5
                )
                self.assertIs(source.body, False)
                self.assertIs(source.handler, research_posts)
                self.assertEqual(source.vendor, source.name)

    def test_a_site_that_forbids_automated_reading_is_not_read(self):
        self.assertFalse([s.id for s in SOURCES if "specterops" in s.url])


class WordPress(unittest.TestCase):
    def setUp(self):
        self.feed = support.fixture("research_wordpress.xml")

    def test_unit_42_keeps_only_its_research_category(self):
        articles, result = support.read(BY_ID["unit42"], self.feed)
        self.assertEqual(
            [article["link"] for article in articles],
            ["https://research.example/grey-heron/"],
        )
        self.assertEqual((result.read, result.dropped["filter"]), (5, 3))

    def test_talos_drops_its_newsletter_and_staff_profiles(self):
        articles, _ = support.read(BY_ID["cisco_talos"], self.feed)
        self.assertEqual(
            [article["title"] for article in articles],
            ["Our year in ten charts", "Grey Heron steals tokens from build agents"],
        )

    def test_a_post_with_no_date_is_counted_and_left_out(self):
        articles, result = support.read(BY_ID["volexity"], self.feed)
        self.assertNotIn("A draft with no date", [a["title"] for a in articles])
        self.assertEqual(result.dropped["no_date"], 1)

    def test_the_summary_is_free_of_what_wordpress_adds(self):
        article = support.read(BY_ID["dfir_report"], self.feed)[0][-1]
        self.assertEqual(
            article["summary"],
            "The intruder used CVE-2026-100001 to reach a build agent and read its "
            "tokens. One week after the...",
        )
        self.assertEqual(article["author"], "The DFIR Report")


class SummaryOnly(unittest.TestCase):
    def test_a_whole_post_in_the_description_is_cut_for_every_blog(self):
        paragraph = f"<p>{SENTENCE * 4}</p>"
        whole = paragraph * 200 + "<p>The last line of the post.</p>"
        for source in SOURCES:
            with self.subTest(source.id):
                feed = post(whole).replace(
                    b"<title>A made",
                    b"<category>Threat Research</category><title>A made",
                )
                articles, _ = support.read(source, feed)
                article = articles[0]
                self.assertLessEqual(len(article["summary"]), 300)
                self.assertEqual(
                    article["summary"][-3:], "..." if source.excerpt else ""
                )
                self.assertNotIn("body", article)
                self.assertNotIn("links", article)
                # Only what is written counts: the private keys go before that.
                written = {k: v for k, v in article.items() if not k.startswith("_")}
                self.assertLess(len(json.dumps(written)), 1500)
                self.assertNotIn("The last line", json.dumps(written))

    def test_terms_that_allow_no_copying_leave_a_title_and_a_link(self):
        silent = [source for source in SOURCES if not source.excerpt]
        self.assertEqual([source.id for source in silent], ["unit42", "cloudbrothers"])
        for source in silent:
            with self.subTest(source.id):
                feed = post(f"{SENTENCE}It used CVE-2026-100001 in Microsoft Sentinel.")
                feed = feed.replace(
                    b"<title>A made",
                    b"<category>Threat Research</category><title>A made",
                )
                [article], _ = support.read(source, feed)
                self.assertEqual(article["summary"], "")
                written = {k: v for k, v in article.items() if not k.startswith("_")}
                self.assertNotIn("intruder", json.dumps(written))
                # The text still says what the post is about.
                self.assertIn("sentinel", [tag["id"] for tag in article["products"]])
                self.assertIn("CVE-2026-100001", article["_text"])

    def test_a_cve_id_beyond_the_cut_is_still_found(self):
        article = read_one(
            BY_ID["google_threat_intel"],
            f"<p>{SENTENCE * 20}</p><p>They used CVE-2026-100003.</p>",
        )
        self.assertNotIn("CVE-2026-100003", article["summary"])
        self.assertIn("CVE-2026-100003", article["_text"])


class Opening(unittest.TestCase):
    def test_a_byline_and_a_heading_are_not_the_summary(self):
        html = (
            '<div class="block"><p><span style="x">Written by: Ada Example, Bo Example'
            "</span></p>\n<hr />\n<h3><span>Introduction</span><strong>\xa0</strong></h3>\n"
            "<p>In May 2026 a build server was taken over.</p></div>"
        )
        self.assertEqual(
            first_sentences(html), "In May 2026 a build server was taken over."
        )

    def test_a_byline_later_in_the_post_stays(self):
        html = "<p>The note was signed.</p><p>It read: Written by: nobody.</p>"
        self.assertEqual(
            first_sentences(html), "The note was signed. It read: Written by: nobody."
        )

    def test_pictures_and_players_leave_no_words_behind(self):
        html = (
            "<p>Welcome back.</p><figure class='kg-video-card'><div><video></video>"
            "<span>0:00</span> /<span>0:12</span><button>1x</button></div></figure>"
            "<p>The gateway falls over.</p>"
        )
        self.assertEqual(first_sentences(html), "Welcome back. The gateway falls over.")

    def test_a_cut_the_feed_made_is_marked(self):
        for html, expected in {
            "<p>We have</p>": "We have...",
            "<p>It runs from this address:</p>": "It runs from this address...",
            "<p>It is fixed.</p>": "It is fixed.",
            '<p>They called it "fixed."</p>': 'They called it "fixed."',
            "<p>Is it fixed?</p>": "Is it fixed?",
            "": "",
        }.items():
            with self.subTest(html):
                self.assertEqual(first_sentences(html), expected)

    def test_it_always_fits(self):
        for length in range(290, 310):
            self.assertLessEqual(len(first_sentences("x" * length)), 300)


class Medium(unittest.TestCase):
    def test_the_link_has_no_tracking(self):
        article = read_one(
            BY_ID["doublepulsar"],
            "<p>Patch now.</p>",
            link="https://research.example/patch-now-1a2b?source=rss----8a---4",
        )
        self.assertEqual(article["link"], "https://research.example/patch-now-1a2b")

    def test_an_id_with_a_typeset_dash_is_put_right(self):
        article = read_one(
            BY_ID["doublepulsar"],
            "<h3>A bad bug</h3><p>It is CVE-2026\u2013100004.</p>",
            title="A bad bug: CVE\u20112026\u2011100004",
        )
        self.assertEqual(article["summary"], "It is CVE-2026-100004.")
        self.assertEqual(article["title"], "A bad bug: CVE-2026-100004")


class Authors(unittest.TestCase):
    def test_a_name_loses_its_handle_and_a_stand_in_is_dropped(self):
        for source_id, given, expected in (
            ("watchtowr_labs", "Ada Example (@adaexample)", "Ada Example"),
            ("cloudbrothers", "Autor", "Fabian Bader"),
            ("dfir_report", "editor", "The DFIR Report"),
            ("volexity", "Bo Example", "Bo Example"),
            ("volexity", "", "Volexity"),
        ):
            with self.subTest(given):
                article = read_one(BY_ID[source_id], "<p>Text.</p>", author=given)
                self.assertEqual(article["author"], expected)


class Products(unittest.TestCase):
    def test_a_product_the_post_names_or_else_threat_intelligence(self):
        for text, expected in {
            "<p>A way round Conditional Access in Microsoft Entra.</p>": "entra",
            "<p>A gateway falls over before the sign-in page.</p>": "threat-intelligence",
        }.items():
            article = read_one(BY_ID["dirkjanm"], text)
            self.assertEqual([p["id"] for p in article["products"]], [expected])

    def test_a_post_about_ai_is_still_threat_intelligence(self):
        article = read_one(BY_ID["cisco_talos"], "<p>Notes on an agentic swarm.</p>")
        self.assertEqual(article["tags"], ["Threat Intelligence", "AI Security"])


class Speed(unittest.TestCase):
    def test_no_byline_takes_long(self):
        for mark in ("<p>Written by:", "<p", "(@", " "):
            with self.subTest(mark=mark):
                text = mark * (200_000 // len(mark))
                started = time.monotonic()
                first_sentences(text)
                read_one(BY_ID["volexity"], "Text.", author=f"A{escape(text)}")
                self.assertLess(time.monotonic() - started, 5)


class Failure(unittest.TestCase):
    def test_a_page_instead_of_a_feed_is_an_error(self):
        source = BY_ID["doublepulsar"]
        for page in (
            b"<html><title>Just a moment...</title></html>",
            http.Fetched(source.url, status=403, error="HTTP 403"),
        ):
            articles, result = support.read(source, {source.url: page})
            self.assertEqual((articles, result.status), ([], "error"))


if __name__ == "__main__":
    unittest.main()

"""The default handler, from a feed's bytes to finished articles."""

import time
import unittest
from datetime import UTC, date, datetime, timedelta

import support
from newsfeed import feeds
from newsfeed.http import Fetched


class Rss(unittest.TestCase):
    def setUp(self):
        self.articles, self.result = support.read(
            support.make_source(body=True), support.fixture("rss.xml")
        )

    def test_newest_first(self):
        self.assertEqual(
            [article["title"] for article in self.articles],
            ["Meet the team at our winter stand", "Copper Heron moves to a new loader"],
        )
        self.assertEqual((self.result.status, self.result.read), ("ok", 2))
        self.assertEqual(self.result.newest, "2026-12-21")

    def test_every_field_the_page_reads(self):
        article = self.articles[1]
        self.assertEqual(article["link"], "https://example.com/blog/copper-heron/")
        self.assertEqual(article["published"], "2026-12-18T09:30:00+00:00")
        self.assertEqual(article["author"], "Example Research Team")
        self.assertEqual(article["source"], "Example feed")
        self.assertEqual(article["source_id"], "example")
        self.assertEqual(article["source_group"], "Research blogs")
        self.assertEqual(article["source_kind"], "rss")
        self.assertEqual(article["source_category"], "Posts")
        self.assertEqual(article["vendor"], "Example")
        self.assertEqual(article["kind"], "post")
        self.assertNotIn("updated", article)
        self.assertNotIn("date_only", article)

    def test_the_summary_has_no_closing_line(self):
        self.assertEqual(
            self.articles[1]["summary"],
            "The group we call Copper Heron now uses a loader that hides in a printer driver \u2026",
        )

    def test_the_body_has_paragraphs_and_only_links_to_other_pages(self):
        article = self.articles[1]
        self.assertIn("\n\nOverview\n\nThe group we call", article["body"])
        self.assertIn("Monday First seen", article["body"])
        self.assertEqual(
            article["links"],
            [
                {"label": "the indicators", "url": "https://example.com/indicators"},
                {"label": "the rule", "url": "https://example.com/rule"},
            ],
        )
        self.assertNotIn("body", self.articles[0])

    def test_a_mailbox_is_not_an_author(self):
        self.assertEqual(self.articles[0]["author"], "Example")

    def test_the_whole_text_is_there_for_the_enrichment(self):
        self.assertIn("CVE-2026-100001", self.articles[1]["_text"])


class NoBody(unittest.TestCase):
    def test_a_source_that_may_not_store_text_stores_a_summary_and_nothing_else(self):
        articles, _ = support.read(support.make_source(), support.fixture("rss.xml"))
        for article in articles:
            self.assertNotIn("body", article)
            self.assertNotIn("links", article)
            self.assertLessEqual(len(article["summary"]), 300)


class Atom(unittest.TestCase):
    def setUp(self):
        self.articles, _ = support.read(
            support.make_source(), support.fixture("atom.xml")
        )

    def test_published_and_updated(self):
        article = self.articles[1]
        self.assertEqual(article["published"], "2026-12-10T12:00:00+00:00")
        self.assertEqual(article["updated"], "2026-12-20T09:00:00+00:00")
        self.assertEqual(
            article["summary"], "A made-up token in Microsoft Entra kept working."
        )
        self.assertEqual([p["id"] for p in article["products"]], ["entra"])

    def test_updated_stands_in_when_there_is_no_published(self):
        article = self.articles[0]
        self.assertEqual(article["title"], "v1.2.0")
        self.assertEqual(article["published"], "2026-12-15T00:17:23+00:00")
        self.assertNotIn("updated", article)


class Dates(unittest.TestCase):
    def test_an_entry_with_no_date_is_dropped_and_counted(self):
        feed = support.rss(
            ("Dated", "https://example.com/1", "Fri, 18 Dec 2026 09:30:00 GMT"),
            ("Undated", "https://example.com/2", ""),
            ("Unreadable", "https://example.com/3", "last Tuesday"),
        )
        articles, result = support.read(support.make_source(), feed)
        self.assertEqual([article["title"] for article in articles], ["Dated"])
        self.assertEqual((result.status, result.dropped["no_date"]), ("ok", 2))

    def test_a_feed_with_no_dates_at_all_is_an_error(self):
        feed = support.rss(
            ("One", "https://example.com/1", ""), ("Two", "https://example.com/2", "")
        )
        articles, result = support.read(support.make_source(), feed)
        self.assertEqual(articles, [])
        self.assertEqual(result.status, "error")
        self.assertEqual(result.detail, "no entry has a date that can be read")

    def test_a_date_with_no_time_is_marked(self):
        for written in ("2026-12-18", "Fri, 18 Dec 2026", "18 Dec 2026"):
            with self.subTest(written=written):
                feed = support.rss(("One", "https://example.com/1", written))
                [article], _ = support.read(support.make_source(), feed)
                self.assertEqual(article["published"], "2026-12-18T00:00:00+00:00")
                self.assertIs(article["date_only"], True)

    def test_midnight_to_the_second_is_a_date_with_no_time(self):
        # A second past midnight is a time. So is midnight in Redmond, which is 08:00 here.
        for written, date_only in (
            ("Fri, 18 Dec 2026 00:00:00 +0000", True),
            ("Fri, 18 Dec 2026 00:00:52 Z", False),
            ("Fri, 18 Dec 2026 00:00:00 -0800", False),
        ):
            with self.subTest(written=written):
                feed = support.rss(("One", "https://example.com/1", written))
                [article], _ = support.read(support.make_source(), feed)
                self.assertEqual("date_only" in article, date_only)

    def test_a_summary_starts_at_the_first_sentence(self):
        text = "<![CDATA[<h5>Co-author: Ada Example</h5><p>Kettles boil over.</p>]]>"
        when = "Fri, 18 Dec 2026 09:30:00 GMT"
        feed = support.rss(("One", "https://example.com/1", when, text))
        [article], _ = support.read(support.make_source(), feed)
        self.assertEqual(article["summary"], "Kettles boil over.")

    def test_a_two_digit_year_and_an_offset(self):
        feed = support.rss(
            ("One", "https://example.com/1", "Fri, 18 Dec 26 12:00:00 -0800")
        )
        [article], _ = support.read(support.make_source(), feed)
        self.assertEqual(article["published"], "2026-12-18T20:00:00+00:00")

    def test_parse_when(self):
        for text, when in {
            "2026-12-18": date(2026, 12, 18),
            "2026-12-18T09:30:00Z": datetime(2026, 12, 18, 9, 30, tzinfo=UTC),
            "2026-12-18T09:30:00": datetime(2026, 12, 18, 9, 30, tzinfo=UTC),
            "Fri, 18 Dec 2026 09:30:00 +0100": datetime(
                2026, 12, 18, 8, 30, tzinfo=UTC
            ),
            "2026-02-30": None,
            "soon": None,
            "": None,
            None: None,
        }.items():
            with self.subTest(text=text):
                self.assertEqual(feeds.parse_when(text), when)


class Health(unittest.TestCase):
    def test_a_board_that_is_gone_is_empty(self):
        articles, result = support.read(
            support.make_source(), support.fixture("gone.xml")
        )
        self.assertEqual(
            (articles, result.status, result.http_status), ([], "empty", 200)
        )
        self.assertIn("Resource Not Found", result.detail)

    def test_a_feed_with_no_entries_is_empty(self):
        _, result = support.read(support.make_source(), support.rss())
        self.assertEqual(
            (result.status, result.detail), ("empty", "the feed holds no entries")
        )

    def test_an_answer_that_is_not_a_feed_is_an_error(self):
        for body in (support.fixture("page.html"), b'{"error": "no"}', b"nothing"):
            with self.subTest(body=body):
                _, result = support.read(support.make_source(), body)
                self.assertEqual(result.status, "error")
                self.assertEqual(result.detail, "the answer is not a feed")

    def test_an_empty_answer_is_an_error(self):
        _, result = support.read(support.make_source(), b" \n")
        self.assertEqual(
            (result.status, result.detail), ("error", "the answer is empty")
        )

    def test_an_http_error_is_an_error(self):
        _, result = support.read(support.make_source(), {})
        self.assertEqual((result.status, result.http_status), ("error", 404))

    def test_entries_that_are_all_old_leave_the_source_ok(self):
        feed = support.rss(
            ("Old", "https://example.com/1", "Thu, 01 Oct 2026 09:00:00 GMT")
        )
        articles, result = support.read(support.make_source(), feed)
        self.assertEqual((articles, result.status), ([], "ok"))
        self.assertEqual((result.dropped["window"], result.newest), (1, "2026-10-01"))

    def test_half_a_character_in_one_entry_does_not_lose_the_feed(self):
        when = "Fri, 18 Dec 2026 09:30:00 GMT"
        feed = support.rss(
            ("Bro&#xD800;ken &#55357; and &#x41;", "https://example.com/1", when),
            ("Good", "https://example.com/2", when),
        )
        articles, _ = support.read(support.make_source(), feed)
        self.assertEqual(
            [article["title"] for article in articles], ["Broken and A", "Good"]
        )

    def test_a_very_long_word_does_not_hold_the_run_or_lose_the_feed(self):
        # The address feedparser looks for in an author: 80 KB of this took it ten seconds.
        when = "Fri, 18 Dec 2026 09:30:00 GMT"
        feed = support.rss(
            ("One", "https://example.com/1", when, "QUFB" * 2000),
            ("Two", "https://example.com/2", when),
        ).replace(b"</item>", b"<author>" + b"a" * 200_000 + b"</author></item>")
        started = time.monotonic()
        articles, result = support.read(support.make_source(), feed)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual([a["title"] for a in articles], ["One", "Two"])
        self.assertEqual(result.status, "ok")
        self.assertLessEqual(len(articles[0]["author"]), 120)

    def test_an_ordinary_long_word_is_left_whole(self):
        word = "a1.b-c+" * 285  # 1,995 characters
        feed = support.rss(
            ("One", f"https://example.com/{word}", "Fri, 18 Dec 2026 09:30:00 GMT")
        )
        [article], _ = support.read(support.make_source(), feed)
        self.assertEqual(article["link"], f"https://example.com/{word}")

    def test_a_feed_is_never_taken_for_a_file_name(self):
        _, result = support.read(
            support.make_source(), str(support.FIXTURES / "rss.xml")
        )
        self.assertEqual(result.detail, "the answer is not a feed")


class Filters(unittest.TestCase):
    def titles(self, **rules):
        articles, self.result = support.read(
            support.make_source(**rules), support.fixture("rss.xml")
        )
        return [article["title"][:11] for article in articles]

    def test_include_and_exclude_categories(self):
        self.assertEqual(
            self.titles(include_categories=("threat research",)), ["Copper Hero"]
        )
        self.assertEqual(self.result.dropped["filter"], 1)
        self.assertEqual(self.titles(exclude_categories=("Events",)), ["Copper Hero"])

    def test_drop_titles_and_keep_titles(self):
        self.assertEqual(self.titles(drop_titles=(r"^meet the team",)), ["Copper Hero"])
        self.assertEqual(
            self.titles(keep_titles=(r"\bloader\b", r"\bstand\b")),
            ["Meet the te", "Copper Hero"],
        )
        self.assertEqual(
            self.titles(keep_titles=(r"loader",), drop_titles=(r"heron",)), []
        )


class WindowAndCap(unittest.TestCase):
    def item(self, number, when):
        return (
            f"Item {number}",
            f"https://example.com/{number}",
            when.strftime("%a, %d %b %Y %H:%M:%S GMT"),
        )

    def test_the_edge_of_the_window(self):
        edge = support.NOW - timedelta(days=30)
        feed = support.rss(
            self.item(1, edge), self.item(2, edge - timedelta(seconds=1))
        )
        articles, result = support.read(support.make_source(), feed)
        self.assertEqual([article["title"] for article in articles], ["Item 1"])
        self.assertEqual(result.dropped["window"], 1)

    def test_nothing_is_kept_past_120_days_whatever_the_source_asks(self):
        feed = support.rss(
            self.item(1, support.NOW - timedelta(days=119)),
            self.item(2, support.NOW - timedelta(days=121)),
        )
        articles, _ = support.read(support.make_source(window_days=365), feed)
        self.assertEqual([article["title"] for article in articles], ["Item 1"])

    def test_the_cap_keeps_the_newest_of_a_feed_in_any_order(self):
        hours = (5, 90, 1, 700, 40)
        feed = support.rss(
            *(self.item(h, support.NOW - timedelta(hours=h)) for h in hours)
        )
        articles, result = support.read(support.make_source(max_entries=2), feed)
        self.assertEqual(
            [article["title"] for article in articles], ["Item 1", "Item 5"]
        )
        self.assertEqual(result.dropped["cap"], 3)

    def test_the_cap_counts_what_the_filter_leaves(self):
        feed = support.rss(
            *(self.item(h, support.NOW - timedelta(hours=h)) for h in range(1, 9))
        )
        articles, _ = support.read(
            support.make_source(max_entries=2, drop_titles=(r"Item [1-4]$",)), feed
        )
        self.assertEqual(
            [article["title"] for article in articles], ["Item 5", "Item 6"]
        )

    def test_a_link_twice_in_one_feed_takes_one_place(self):
        when = "Fri, 18 Dec 2026 0{}:00:00 GMT"
        feed = support.rss(
            ("First text", "https://example.com/1", when.format(1)),
            ("Revised text", "https://example.com/1", when.format(2)),
            ("Another", "https://example.com/2", when.format(0)),
        )
        articles, result = support.read(support.make_source(max_entries=2), feed)
        self.assertEqual([a["title"] for a in articles], ["Revised text", "Another"])
        self.assertEqual(result.dropped["duplicate"], 1)

    def test_an_entry_with_no_title_or_no_https_link_is_invalid(self):
        when = "Fri, 18 Dec 2026 09:30:00 GMT"
        feed = support.rss(
            ("", "https://example.com/1", when),
            ("Plain http", "http://example.com/2", when),
            ("Script", "javascript:alert(1)", when),
            ("Good", "https://example.com/4", when),
        )
        articles, result = support.read(support.make_source(), feed)
        self.assertEqual([article["title"] for article in articles], ["Good"])
        self.assertEqual(result.dropped["invalid"], 3)

    def test_a_feed_with_no_valid_entry_is_an_error(self):
        # As "ok" with nothing in it, a source that changes its links would vanish in silence.
        bad = ("Plain http", "http://example.com/1", "Fri, 18 Dec 2026 09:30:00 GMT")
        articles, result = support.read(support.make_source(), support.rss(bad))
        self.assertEqual((articles, result.status), ([], "error"))
        self.assertEqual(result.detail, "no entry in it is valid")
        # A good entry, however old, says that the feed itself still reads.
        old = ("Old", "https://example.com/2", "Thu, 01 Oct 2026 09:00:00 GMT")
        _, result = support.read(support.make_source(), support.rss(bad, old))
        self.assertEqual(result.status, "ok")

    def test_a_date_in_the_future_never_holds_the_top_of_the_page(self):
        feed = support.rss(
            self.item(1, support.NOW + timedelta(days=364)),
            self.item(2, support.NOW - timedelta(days=7)),
            ("Item 3", "https://example.com/3", "Fri, 31 Dec 9998 23:59:59 GMT"),
        )
        articles, result = support.read(support.make_source(), feed)
        self.assertEqual([article["title"] for article in articles], ["Item 2"])
        self.assertEqual((result.newest, result.dropped["invalid"]), ("2026-12-18", 2))

    def test_a_date_that_is_already_tomorrow_somewhere_is_kept(self):
        feed = support.rss(self.item(1, support.NOW + timedelta(hours=14)))
        articles, _ = support.read(support.make_source(), feed)
        self.assertEqual(len(articles), 1)

    def test_an_item_dated_by_the_day_has_the_whole_of_its_last_day(self):
        feed = support.rss(
            ("Last day", "https://example.com/1", "2026-11-25"),
            ("Day before", "https://example.com/2", "2026-11-24"),
        )
        for hour in (0, 6, 23):
            with self.subTest(hour=hour):
                now = support.NOW.replace(hour=hour)
                articles, result = support.read(support.make_source(), feed, now=now)
                self.assertEqual([a["title"] for a in articles], ["Last day"])
                self.assertEqual(result.dropped["window"], 1)


class Paging(unittest.TestCase):
    WHEN = "Fri, 18 Dec 2026 09:30:00 GMT"

    def page(self, number):
        return support.rss(
            (f"Page {number}", f"https://example.com/{number}", self.WHEN)
        )

    def test_later_pages_are_read(self):
        source = support.make_source(url="https://example.com/feed/?type=post", pages=3)
        pages = {
            source.url: self.page(1),
            "https://example.com/feed/?type=post&paged=2": self.page(2),
            "https://example.com/feed/?type=post&paged=3": self.page(3),
        }
        articles, result = support.read(source, pages)
        self.assertEqual([a["title"] for a in articles], ["Page 1", "Page 2", "Page 3"])
        self.assertEqual(result.read, 3)

    def test_a_missing_page_ends_the_reading_and_not_the_source(self):
        source = support.make_source(url="https://example.com/feed/", pages=3)
        articles, result = support.read(source, {source.url: self.page(1)})
        self.assertEqual((len(articles), result.status), (1, "ok"))

    def test_any_other_fault_on_a_later_page_fails_the_source(self):
        # Read as a short feed, it would lose the older posts and bring them back as new.
        source = support.make_source(url="https://example.com/feed/", pages=3)
        second = f"{source.url}?paged=2"
        for fault in (
            Fetched(second, status=500, error="HTTP 500"),
            Fetched(second, error="timed out"),
            b"<html>Busy</html>",
        ):
            with self.subTest(fault=fault):
                articles, result = support.read(
                    source, {source.url: self.page(1), second: fault}
                )
                self.assertEqual((articles, result.status), ([], "error"))


class BuildArticle(unittest.TestCase):
    def build(self, source=None, **fields):
        return feeds.build_article(
            source or support.make_source(),
            **{
                "title": "One",
                "link": "https://example.com/1",
                "published": "2026-12-18",
            }
            | fields,
        )

    def test_the_source_product_wins_over_the_words(self):
        article = self.build(
            support.make_source(product="splunk"), text="Microsoft Sentinel"
        )
        self.assertEqual([p["id"] for p in article["products"]], ["splunk"])
        self.assertEqual(article["tags"], ["Splunk"])

    def test_the_source_name_is_not_matched(self):
        article = self.build(support.make_source(name="Microsoft Sentinel"))
        self.assertEqual([p["id"] for p in article["products"]], ["general-security"])

    def test_a_fallback_for_a_source_about_one_product(self):
        article = self.build(fallback="defender-xdr")
        self.assertEqual([p["id"] for p in article["products"]], ["defender-xdr"])
        article = self.build(fallback="defender-xdr", text="Microsoft Purview")
        self.assertEqual([p["id"] for p in article["products"]], ["purview"])

    def test_only_the_start_of_a_long_text_is_matched(self):
        article = self.build(text="word " * 300 + "Microsoft Sentinel")
        self.assertEqual([p["id"] for p in article["products"]], ["general-security"])

    def test_a_grouped_item(self):
        article = self.build(
            title="Example advisories: 2 published on 18 December 2026",
            link="https://example.com/#2026-12-18",
            published=date(2026, 12, 18),
            summary="2 advisories.",
            children=[
                {"title": "<b>One</b>", "link": "https://example.com/a"},
                {
                    "title": "Two",
                    "link": "https://example.com/b",
                    "ref": "https://example.com/r",
                },
            ],
            counts={"advisories": 2},
            kind="advisory",
            category="Advisories",
        )
        self.assertEqual(
            article["children"][0], {"title": "One", "link": "https://example.com/a"}
        )
        self.assertEqual(article["children"][1]["ref"], "https://example.com/r")
        self.assertEqual(article["counts"], {"advisories": 2})
        self.assertEqual(
            (article["kind"], article["summary"]), ("advisory", "2 advisories.")
        )
        self.assertIs(article["date_only"], True)

    def test_no_more_than_40_children(self):
        rows = [
            {"title": str(n), "link": f"https://example.com/{n}"} for n in range(50)
        ]
        self.assertEqual(len(self.build(children=rows)["children"]), 40)

    def test_updated_is_kept_only_when_it_is_later(self):
        self.assertNotIn("updated", self.build(updated="2026-12-18"))
        self.assertNotIn("updated", self.build(updated="2026-12-17"))
        self.assertEqual(
            self.build(updated="2026-12-19")["updated"], "2026-12-19T00:00:00+00:00"
        )

    def test_a_date_that_cannot_be_read_is_an_error_and_not_today(self):
        with self.assertRaises(ValueError):
            self.build(published="soon")


if __name__ == "__main__":
    unittest.main()

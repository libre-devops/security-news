"""
What the pipeline did when it was one script, and must still do. These tests passed against that
script (scripts/fetch_feeds.py at commit ad69052) before the code moved.
"""

import unittest

import support
from newsfeed.classify import classify_products as classify
from newsfeed.feeds import entry_article, passes_category_filter
from newsfeed.message_center import normalize_message, parse_graph_datetime
from newsfeed.pipeline import merge
from newsfeed.sources import SOURCES
from newsfeed.text import clean_html, extract_links, truncate

GRAPH_SOURCE = next(source for source in SOURCES if source.id == "message_center")


def make_source(**fields):
    return support.make_source(body=True, **fields)


def body_and_links(source, entry):
    article = entry_article(entry, source)
    return article.get("body"), article.get("links")


def deduplicate(articles):
    source = make_source()
    return merge([source], {source.id: articles}, support.make_ctx({}))


class CleanHtml(unittest.TestCase):
    def test_tags_go_and_entities_are_decoded(self):
        self.assertEqual(clean_html("<p>One &amp; <b>two</b></p>"), "One & two")

    def test_a_word_split_by_an_inline_tag_stays_one_word(self):
        self.assertEqual(clean_html("Net<b>Work</b>er"), "NetWorker")

    def test_whitespace_collapses_to_single_spaces(self):
        self.assertEqual(clean_html("  one\n\n two\t three "), "one two three")

    def test_nothing_in_gives_nothing_out(self):
        self.assertEqual(clean_html(""), "")
        self.assertEqual(clean_html(None), "")

    def test_a_script_tag_never_survives_as_markup(self):
        self.assertNotIn(
            "<", clean_html('<script src="https://example.com/x.js"></script>Text')
        )


class Truncate(unittest.TestCase):
    def test_a_short_text_is_untouched(self):
        self.assertEqual(truncate("short text", 300), "short text")

    def test_a_long_text_is_cut_at_a_word_and_marked(self):
        cut = truncate("alpha beta gamma delta epsilon", 18)
        self.assertTrue(cut.endswith("..."))
        self.assertIn(cut.removesuffix("..."), ("alpha beta", "alpha beta gamma"))


class Classifier(unittest.TestCase):
    def ids(self, title, text=""):
        return [product["id"] for product in classify(title, text)]

    def test_each_microsoft_product_is_found_by_its_full_name(self):
        for name, product in {
            "Microsoft Defender XDR": "defender-xdr",
            "Microsoft Defender for Endpoint": "defender-endpoint",
            "Microsoft Defender for Identity": "defender-identity",
            "Microsoft Defender for Cloud Apps": "defender-cloud-apps",
            "Microsoft Defender for Office 365": "defender-office",
            "Microsoft Defender for Cloud": "defender-cloud",
            "Microsoft Sentinel": "sentinel",
            "Microsoft Security Copilot": "security-copilot",
            "Microsoft Purview": "purview",
        }.items():
            with self.subTest(name=name):
                self.assertIn(product, self.ids(f"New in {name} this month"))

    def test_the_short_name_works_in_the_text_too(self):
        self.assertIn(
            "sentinel", self.ids("A new connector", "It sends its logs to Sentinel.")
        )

    def test_a_word_that_only_contains_a_name_does_not_count(self):
        self.assertNotIn("sentinel", self.ids("SentinelOne publishes a report"))

    def test_an_abbreviation_alone_is_not_enough(self):
        self.assertEqual(self.ids("MDE"), ["general-security"])

    def test_threat_intelligence_and_ai_security_match_on_their_words(self):
        self.assertIn("threat-intelligence", self.ids("Ransomware hits a hospital"))
        self.assertIn("ai-security", self.ids("Prompt injection in a chat assistant"))

    def test_an_item_with_no_product_is_general_security(self):
        self.assertEqual(
            classify("A quiet week", "Nothing to report."),
            [{"id": "general-security", "name": "General Security", "score": 1}],
        )

    def test_the_strongest_match_comes_first(self):
        found = self.ids(
            "Microsoft Sentinel and Purview",
            "Microsoft Sentinel reads the Purview audit log.",
        )
        self.assertEqual(found, ["sentinel", "purview"])


class CategoryFilter(unittest.TestCase):
    def test_no_filter_keeps_everything(self):
        self.assertTrue(passes_category_filter(make_source(), []))

    def test_include_needs_one_match_in_any_case(self):
        source = make_source(include_categories=("Microsoft Purview",))
        self.assertTrue(passes_category_filter(source, ["Teams", "microsoft purview"]))
        self.assertFalse(passes_category_filter(source, ["Teams"]))
        self.assertFalse(passes_category_filter(source, []))

    def test_exclude_wins_over_include(self):
        source = make_source(
            include_categories=("Security",), exclude_categories=("Events",)
        )
        self.assertFalse(passes_category_filter(source, ["Security", "events"]))


class BodyAndLinks(unittest.TestCase):
    LONG = "A sentence that carries on. " * 30

    def test_the_full_content_wins_over_the_summary(self):
        entry = {
            "title": "Post",
            "link": "https://example.com/1",
            "summary": "Short.",
            "content": [{"value": f"<p>{self.LONG}</p>"}],
            "published": "Tue, 01 Dec 2026 09:00:00 GMT",
        }
        body, links = body_and_links(make_source(), entry)
        self.assertTrue(body.startswith("A sentence that carries on."))
        self.assertFalse(links)

    def test_a_text_little_longer_than_the_summary_is_not_stored(self):
        entry = {
            "title": "Post",
            "link": "https://example.com/1",
            "summary": "Two short sentences. That is all.",
            "published": "Tue, 01 Dec 2026 09:00:00 GMT",
        }
        self.assertEqual(body_and_links(make_source(), entry), (None, None))

    def test_links_keep_a_plain_label_and_a_web_address(self):
        html = (
            '<a href="https://example.com/a?x=1&amp;y=2"><b>First</b> link</a>'
            '<a href="https://example.com/a?x=1&amp;y=2">Same again</a>'
            '<a href="javascript:alert(1)">Script</a>'
            '<a href="mailto:someone@example.com">Mail</a>'
            '<a href="/relative">Relative</a>'
            '<a href="https://example.com/b"></a>'
        )
        self.assertEqual(
            extract_links(html),
            [
                {"label": "First link", "url": "https://example.com/a?x=1&y=2"},
                {"label": "https://example.com/b", "url": "https://example.com/b"},
            ],
        )

    def test_no_more_than_twelve_links_are_kept(self):
        html = "".join(
            f'<a href="https://example.com/{n}">Link {n}</a>' for n in range(20)
        )
        self.assertEqual(len(extract_links(html)), 12)


class GraphDates(unittest.TestCase):
    def test_seven_fractional_digits_are_trimmed(self):
        self.assertEqual(
            parse_graph_datetime("2026-12-18T09:30:15.1234567Z"),
            "2026-12-18T09:30:15.123456+00:00",
        )

    def test_a_whole_second_and_a_missing_zone(self):
        self.assertEqual(
            parse_graph_datetime("2026-12-18T09:30:15Z"), "2026-12-18T09:30:15+00:00"
        )
        self.assertEqual(
            parse_graph_datetime("2026-12-18T09:30:15"), "2026-12-18T09:30:15+00:00"
        )

    def test_a_date_that_cannot_be_read_is_none_and_not_today(self):
        # The one thing here that the script did another way: it gave the time of the call.
        for text in ("", None, "last Tuesday"):
            self.assertEqual(parse_graph_datetime(text), "")


class GraphMessages(unittest.TestCase):
    def message(self, **changes):
        return {
            "id": "MC0000001",
            "title": "Microsoft Defender XDR: a made-up change",
            "startDateTime": "2026-12-01T00:00:00Z",
            "lastModifiedDateTime": "2026-12-18T09:30:15.12Z",
            "services": ["Microsoft Defender XDR"],
            "body": {
                "contentType": "html",
                "content": '<p>A change is coming. <a href="https://example.com/more">Read on</a></p>',
            },
        } | changes

    def test_a_message_becomes_an_article(self):
        article = normalize_message(self.message(), GRAPH_SOURCE)
        self.assertEqual(article["title"], "Microsoft Defender XDR: a made-up change")
        self.assertEqual(
            article["link"],
            "https://admin.microsoft.com/#/MessageCenter/:/messages/MC0000001",
        )
        self.assertEqual(article["published"], "2026-12-18T09:30:15.120000+00:00")
        self.assertEqual(article["summary"], "A change is coming. Read on")
        self.assertEqual(article["body"], "A change is coming. Read on")
        self.assertEqual(
            article["links"], [{"label": "Read on", "url": "https://example.com/more"}]
        )
        self.assertEqual(article["message_id"], "MC0000001")
        self.assertEqual(article["services"], ["Microsoft Defender XDR"])
        self.assertEqual(article["source_id"], "message_center")
        self.assertEqual(article["source_kind"], "graph")
        self.assertEqual(article["author"], "Microsoft")

    def test_the_message_center_tag_comes_first_and_general_never_joins_it(self):
        article = normalize_message(self.message(), GRAPH_SOURCE)
        self.assertEqual(
            article["tags"], ["Microsoft Message Center", "Microsoft Defender XDR"]
        )
        plain = self.message(title="A made-up change", services=["Another service"])
        article = normalize_message(plain, GRAPH_SOURCE)
        self.assertEqual([p["id"] for p in article["products"]], ["message-center"])

    def test_the_start_date_stands_in_for_a_missing_change_date(self):
        article = normalize_message(
            self.message(lastModifiedDateTime=None), GRAPH_SOURCE
        )
        self.assertEqual(article["published"], "2026-12-01T00:00:00+00:00")

    def test_a_message_with_no_id_is_dropped(self):
        self.assertIsNone(normalize_message(self.message(id=""), GRAPH_SOURCE))


class Deduplication(unittest.TestCase):
    def test_the_first_item_with_a_link_is_the_one_kept(self):
        now = support.NOW.isoformat()
        articles = [
            {"title": "First", "link": "https://example.com/1", "published": now},
            {"title": "Second", "link": "https://example.com/2", "published": now},
            {
                "title": "First, from another source",
                "link": "https://example.com/1",
                "published": now,
            },
        ]
        self.assertEqual(
            [a["title"] for a in deduplicate(articles)], ["First", "Second"]
        )


if __name__ == "__main__":
    unittest.main()

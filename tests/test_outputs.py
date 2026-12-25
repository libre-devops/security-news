"""The files a run writes: feeds.json line by line, and every feed read back by a feed reader."""

import contextlib
import io
import json
import random
import tempfile
import unittest
from pathlib import Path

import feedparser
import support
from newsfeed import outputs
from newsfeed.classify import PRODUCTS, product_tag
from newsfeed.model import GROUPS, KINDS

NOW = "2026-12-25T06:00:00+00:00"


def article(number=1, *, products=("general-security",), **fields):
    return {
        "title": f"Item {number}",
        "link": f"https://example.com/{number}",
        "published": "2026-12-20T09:30:00+00:00",
        "kind": "post",
        "summary": f"About item {number}.",
        "source": "Example feed",
        "source_id": "example",
        "source_group": "Research blogs",
        "vendor": "Example",
        "products": [product_tag(product) for product in products],
    } | fields


def addition(number, **fields):
    return {
        "id": f"CVE-2026-{90000 + number}",
        "vendor": "Contoso",
        "product": "Gateway",
        "name": "Contoso Gateway <Path> & Traversal Vulnerability",
        "added": "2026-12-23",
        "due": "2026-12-26",
        "ransomware": False,
    } | fields


def payload(*articles, recent=()):
    rows = [{"id": "example", "home": "https://example.com/"}]
    blocks = {
        "cves": {"CVE-2026-90001": {"kev": "2026-12-23"}, "CVE-2026-90002": {}},
        "kev": {"version": "2026.12.23", "count": 2, "recent": list(recent)},
        "epss": {"date": "2026-12-24"},
    }
    return outputs.build_payload(list(articles), rows, blocks, NOW)


class Written(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.out = Path(folder.name)

    def write(self, *articles, **options):
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            outputs.write_all(payload(*articles, **options), self.out)
        self.printed = printed.getvalue()

    def names(self):
        return sorted(path.name for path in (self.out / "feeds").iterdir())

    def index(self):
        return json.loads((self.out / "feeds/index.json").read_text(encoding="utf-8"))

    def read(self, name):
        """A feed as a feed reader sees it. It has to be sound, with a date and id on each item."""
        feed = feedparser.parse((self.out / name).read_bytes())
        self.assertEqual(feed.bozo, 0, feed.get("bozo_exception"))
        self.assertEqual(feed.version, "rss20")
        for entry in feed.entries:
            self.assertTrue(entry.get("published_parsed"), entry.title)
            self.assertTrue(entry.get("id"), entry.title)
        ids = [entry.id for entry in feed.entries]
        self.assertEqual(len(ids), len(set(ids)))
        return feed


class Json(Written):
    def test_each_article_source_id_and_addition_has_a_line_of_its_own(self):
        given = payload(article(1), article(2), recent=[addition(1), addition(2)])
        text = outputs.feeds_json(given)
        self.assertEqual(json.loads(text), given)
        lines = [line.rstrip(",") for line in text.splitlines()]
        for item in (*given["articles"], *given["kev"]["recent"], *given["sources"]):
            self.assertIn(json.dumps(item, separators=(",", ":")), lines)
        self.assertIn('"CVE-2026-90001":{"kev":"2026-12-23"}', lines)
        self.assertIn('"CVE-2026-90002":{}', lines)
        self.assertIn('"epss":{"date":"2026-12-24"}', lines)

    def test_a_new_article_changes_no_other_line(self):
        before = outputs.feeds_json(payload(article(1), article(2))).splitlines()
        after = outputs.feeds_json(payload(article(3), article(1), article(2)))
        changed = set(after.splitlines()) - set(before)
        self.assertEqual(len(changed), 2, changed)  # the article and the total


class Budget(Written):
    def bodies(self, count):
        """Articles with a long text that does not compress to nothing."""
        words = random.Random(1)
        return [
            article(
                number,
                body=" ".join(f"{words.randrange(10**6)}" for _ in range(600))[:2500],
            )
            for number in range(count)
        ]

    def body_lengths(self):
        text = (self.out / "feeds.json").read_text(encoding="utf-8")
        return [len(item["body"]) for item in json.loads(text)["articles"]]

    def test_a_file_inside_the_budget_is_left_alone(self):
        self.write(*self.bodies(5))
        self.assertEqual(self.body_lengths(), [2500] * 5)
        self.assertIn("texts cut at 2,500 characters", self.printed)

    def test_a_file_over_it_has_its_texts_cut_until_it_fits(self):
        self.write(*self.bodies(100))
        text = (self.out / "feeds.json").read_text(encoding="utf-8")
        self.assertLessEqual(outputs._wire_bytes(text), outputs.MAX_WIRE_BYTES)
        self.assertLess(max(self.body_lengths()), 2500)
        self.assertGreater(min(self.body_lengths()), 500)
        self.assertNotIn("over the budget", self.printed)

    def test_a_message_center_post_keeps_its_text(self):
        post = article(999, source_kind="graph", body="word " * 1000)
        self.write(post, *self.bodies(100))
        self.assertEqual(self.body_lengths()[0], 5000)

    def test_when_nothing_fits_the_file_is_written_and_the_log_says_so(self):
        self.write(*self.bodies(500))
        self.assertLessEqual(max(self.body_lengths()), 500)
        self.assertIn("over the budget of 90,000", self.printed)


class MainFeed(Written):
    def test_the_channel(self):
        self.write(article())
        channel = self.read("feed.xml").feed
        self.assertEqual(channel.title, "Security News")
        self.assertEqual(channel.language, "en-gb")
        self.assertEqual(channel.ttl, "360")
        self.assertIn(
            "https://github.com/libre-devops/security-news#credits", channel.rights
        )
        self.assertEqual(channel.updated, "Fri, 25 Dec 2026 06:00:00 GMT")
        self.assertIn(
            {
                "rel": "self",
                "type": "application/rss+xml",
                "href": "https://security.libredevops.org/data/feed.xml",
            },
            [dict(link) for link in channel.links],
        )

    def test_an_item(self):
        self.write(article(kind="detection", products=("sentinel", "entra")))
        [entry] = self.read("feed.xml").entries
        self.assertEqual((entry.title, entry.link), ("Item 1", "https://example.com/1"))
        self.assertEqual(entry.id, "https://example.com/1")
        raw = (self.out / "feed.xml").read_text(encoding="utf-8")
        self.assertIn('<guid isPermaLink="true">https://example.com/1</guid>', raw)
        self.assertEqual(entry.published, "Sun, 20 Dec 2026 09:30:00 GMT")
        self.assertEqual(entry.summary, "About item 1.")
        self.assertEqual(
            [tag.term for tag in entry.tags],
            ["Detections", "Research blogs", "Microsoft Sentinel", "Microsoft Entra"],
        )
        self.assertEqual(
            (entry.source.title, entry.source.href),
            ("Example feed", "https://example.com/"),
        )

    def test_a_category_is_given_once(self):
        self.write(article(source_group="Splunk", products=("splunk",)))
        [entry] = self.read("feed.xml").entries
        self.assertEqual([tag.term for tag in entry.tags], ["Posts", "Splunk"])

    def test_the_newest_hundred(self):
        self.write(*(article(number) for number in range(130)))
        entries = self.read("feed.xml").entries
        self.assertEqual(len(entries), 100)
        self.assertEqual(entries[0].title, "Item 0")


class HostileText(Written):
    def test_markup_in_a_summary_is_shown_and_never_run(self):
        words = "Fixed in versions < 4.2 & > 3.0 <img src=x onerror=alert(1)> ]]> done"
        self.write(article(summary=words, title="Tom & Jerry's <b> tag"))
        raw = (self.out / "feed.xml").read_text(encoding="utf-8")
        self.assertNotIn("<img", raw)
        [entry] = self.read("feed.xml").entries
        # What the reader takes for HTML holds no tag, only the characters of one.
        self.assertNotIn("<", entry.summary)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", entry.summary)

    def test_a_character_xml_cannot_carry_does_not_spoil_the_file(self):
        self.write(
            article(title="Bad \x00\x0b\x1f\ufffe\ud800 title", summary="A\x08B")
        )
        [entry] = self.read("feed.xml").entries
        self.assertEqual((entry.title, entry.summary), ("Bad  title", "AB"))

    def test_an_address_with_an_ampersand(self):
        link = "https://example.com/?a=1&b=2#2026-12-18"
        self.write(article(link=link))
        [entry] = self.read("feed.xml").entries
        self.assertEqual((entry.link, entry.id), (link, link))


class Views(Written):
    def test_one_feed_for_each_view_that_holds_something(self):
        self.write(
            article(1, kind="advisory", source_group="Google Cloud"),
            article(2, source_group="Microsoft", products=("sentinel", "ai-security")),
            article(3, source_group="Microsoft", products=("message-center",)),
            recent=[addition(1)],
        )
        self.assertEqual(
            self.index(),
            [
                {
                    "file": "kind-advisory.xml",
                    "title": "Advisories",
                    "type": "kind",
                    "items": 1,
                },
                {"file": "kind-post.xml", "title": "Posts", "type": "kind", "items": 2},
                {
                    "file": "from-microsoft.xml",
                    "title": "Microsoft",
                    "type": "group",
                    "items": 2,
                },
                {
                    "file": "from-google-cloud.xml",
                    "title": "Google Cloud",
                    "type": "group",
                    "items": 1,
                },
                {
                    "file": "product-sentinel.xml",
                    "title": "Microsoft Sentinel",
                    "type": "product",
                    "items": 1,
                },
                {
                    "file": "kev.xml",
                    "title": "Known exploited vulnerabilities",
                    "type": "kev",
                    "items": 1,
                },
            ],
        )
        self.assertEqual(
            self.names(), sorted(["index.json", *(row["file"] for row in self.index())])
        )

    def test_each_feed_reads_back_and_holds_its_own_view(self):
        self.write(
            article(1, kind="advisory", products=("splunk",), source_group="Splunk"),
            article(2, products=("entra",), source_group="Microsoft"),
            recent=[addition(1), addition(2)],
        )
        for row in self.index():
            with self.subTest(file=row["file"]):
                feed = self.read(f"feeds/{row['file']}")
                self.assertEqual(len(feed.entries), row["items"])
                self.assertEqual(feed.feed.title, f"Security News: {row['title']}")
                self.assertIn(
                    f"https://security.libredevops.org/data/feeds/{row['file']}",
                    [link.href for link in feed.feed.links],
                )
        [entry] = self.read("feeds/product-entra.xml").entries
        self.assertEqual(entry.title, "Item 2")

    def test_a_feed_links_to_the_same_view_on_the_page(self):
        self.write(
            article(kind="change", source_group="Google Cloud", products=("purview",)),
            recent=[addition(1)],
        )
        for name, query in (
            ("kind-change", "kind=change"),
            ("from-google-cloud", "publisher=google-cloud"),
            ("product-purview", "product=purview"),
            ("kev", "kind=exploited"),
        ):
            channel = self.read(f"feeds/{name}.xml").feed
            self.assertEqual(channel.link, f"https://security.libredevops.org/?{query}")

    def test_the_newest_fifty_and_the_count_says_so(self):
        self.write(*(article(number) for number in range(60)))
        self.assertEqual(self.index()[0]["items"], 50)
        self.assertEqual(len(self.read("feeds/kind-post.xml").entries), 50)

    def test_a_view_that_empties_loses_its_feed_and_other_files_stay(self):
        self.write(article(kind="advisory"), recent=[addition(1)])
        (self.out / "feeds" / "mine.xml").write_text("not ours", encoding="utf-8")
        self.write(article(kind="post"))
        self.assertEqual(
            self.names(),
            ["from-research-blogs.xml", "index.json", "kind-post.xml", "mine.xml"],
        )

    def test_every_name_is_one_the_page_accepts(self):
        everything = [
            article(n, kind=kind, source_group=group, products=tuple(PRODUCTS))
            for n, (kind, group) in enumerate(
                (kind, group) for kind in KINDS for group in GROUPS
            )
        ]
        self.write(*everything, recent=[addition(1)])
        files = [row["file"] for row in self.index()]
        self.assertEqual(
            len(files), len(KINDS) + len(GROUPS) + len(outputs.FEED_PRODUCTS) + 1
        )
        for file in files:
            # FEED_FILE in js/app.js.
            self.assertRegex(file, r"^[a-z0-9][a-z0-9-]{0,60}\.xml$")

    def test_every_microsoft_product_has_a_feed(self):
        not_products = {
            "threat-intelligence",
            "ai-security",
            "splunk",
            "aws-security",
            "gcp-security",
            "hashicorp",
            "cisa-advisories",
            "ncsc-guidance",
            "message-center",
            "general-security",
        }
        self.assertEqual(set(PRODUCTS) - not_products, set(outputs.FEED_PRODUCTS))


class Kev(Written):
    def test_an_addition(self):
        self.write(article(), recent=[addition(1, ransomware=True)])
        [entry] = self.read("feeds/kev.xml").entries
        self.assertEqual(entry.link, "https://www.cve.org/CVERecord?id=CVE-2026-90001")
        self.assertTrue(entry.title.startswith("CVE-2026-90001 Contoso Gateway"))
        self.assertEqual(entry.published, "Wed, 23 Dec 2026 00:00:00 GMT")
        self.assertEqual(
            entry.summary,
            "Added to CISA's KEV catalogue on 23 December 2026. "
            "CISA due date: 26 December 2026. Known use in ransomware campaigns.",
        )
        self.assertEqual([tag.term for tag in entry.tags], ["Contoso", "Gateway"])
        self.assertEqual(entry.source.title, "CISA KEV catalogue")

    def test_one_with_only_an_id_and_a_date(self):
        bare = {"id": "CVE-2026-90009", "added": "2026-12-01", "ransomware": False}
        self.write(article(), recent=[bare])
        [entry] = self.read("feeds/kev.xml").entries
        self.assertEqual(
            (entry.title, entry.summary),
            ("CVE-2026-90009", "Added to CISA's KEV catalogue on 1 December 2026."),
        )

    def test_a_run_that_never_read_the_catalogue_has_no_feed_of_it(self):
        self.write(article())
        self.assertNotIn("kev.xml", self.names())


if __name__ == "__main__":
    unittest.main()

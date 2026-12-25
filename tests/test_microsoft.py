"""The Microsoft family: what each source keeps, and the tags and dates it gives."""

import json
import time
import unittest
from html import escape

import support
from newsfeed.http import Fetched
from newsfeed.model import KEV_URL
from newsfeed.sources import SOURCES as ALL_SOURCES
from newsfeed.sources.microsoft import (
    AI_TOPIC_URL,
    MSRC_RELEASES_URL,
    RETIRED_IDS,
    SOURCES,
    THREAT_TOPIC_URL,
    _markdown_as_html,
)

BY_ID = {source.id: source for source in SOURCES}
BLOG = BY_ID["mssecurity"]
MSRC = BY_ID["msrc"]

POST = "https://www.microsoft.com/en-us/security/blog/2026/12/"


def product_ids(article):
    return [product["id"] for product in article["products"]]


def post(name, day=20, text="A made-up description."):
    """One blog post: its title, its address, its date and its description."""
    link = f"{POST}{name.lower().replace(' ', '-')}/"
    return name, link, f"{day:02} Dec 2026 17:00:00 +0000", text


def three_pages(url, *pages):
    """A topic or the blog: the pages given, then pages that hold one post from long ago."""
    old = [
        ("Old post", f"{url}old-{n}/", "Fri, 02 Jan 2026 09:00:00 +0000")
        for n in (1, 2, 3)
    ]
    rows = [list(page) for page in pages] + [[row] for row in old[len(pages) :]]
    addresses = (url, f"{url}?paged=2", f"{url}?paged=3")
    return {
        address: support.rss(*page)
        for address, page in zip(addresses, rows, strict=True)
    }


def blog_pages(blog, threat=(), ai=()):
    """The nine downloads of the blog: its own three pages and three of each topic."""
    pages = three_pages(BLOG.url, *blog)
    for url, posts in ((THREAT_TOPIC_URL, threat), (AI_TOPIC_URL, ai)):
        pages |= three_pages(url, *([posts] if posts else []))
    return pages


class SecurityBlog(unittest.TestCase):
    def test_three_pages_of_the_blog_are_read(self):
        pages = blog_pages([[post("One")], [post("Two")], [post("Three")]])
        articles, result = support.read(BLOG, pages)
        self.assertEqual([a["title"] for a in articles], ["One", "Two", "Three"])
        self.assertEqual({a["kind"] for a in articles}, {"post"})
        self.assertEqual(result.read - result.dropped["window"], 3)

    def test_a_post_in_the_threat_topic_is_research(self):
        report, other = post("A loader seen in the wild"), post("A new year")
        articles, _ = support.read(BLOG, blog_pages([[report, other]], threat=[report]))
        kinds = {a["title"]: (a["kind"], product_ids(a)) for a in articles}
        self.assertEqual(
            kinds,
            {
                "A loader seen in the wild": ("research", ["threat-intelligence"]),
                "A new year": ("post", ["general-security"]),
            },
        )
        self.assertEqual(
            {a["source_category"] for a in articles},
            {"Threat Intelligence", "Security Blog"},
        )

    def test_a_threat_report_past_the_third_page_is_added(self):
        late, award = post("Late report", 3), post("Example named a Leader", 3)
        articles, result = support.read(
            BLOG, blog_pages([[post("New")]], threat=[late, award])
        )
        self.assertEqual([a["title"] for a in articles], ["New", "Late report"])
        self.assertEqual(articles[1]["kind"], "research")
        self.assertEqual(result.dropped["duplicate"], 0)

    def test_a_busy_month_does_not_push_the_late_reports_out(self):
        blog = [post(f"Post {n}", 24 - n // 2) for n in range(30)]
        late = [post(f"Late report {n}", 2) for n in range(3)]
        pages = blog_pages([blog[:10], blog[10:20], blog[20:]], threat=late)
        articles, result = support.read(BLOG, pages)
        kept = [a["title"] for a in articles if a["kind"] == "research"]
        self.assertEqual(len(kept), 3)
        self.assertEqual((len(articles), result.dropped["cap"]), (33, 0))

    def test_the_list_of_headings_is_not_the_start_of_the_text(self):
        text = "A made-up crew boils kettles. " * 20
        contents = (
            '<aside class="table-of-contents-block accordion" id="a"><button>In this '
            "article</button><ul><li>How it boils</li><li>Mitigation</li></ul></aside>"
        )
        other = '<aside class="note">A note to keep.</aside>'
        posts = [
            post("With a list", 20, escape(f"{contents}<p>{text}</p>{other}")),
            post("Without one", 19, escape(f"{other}<p>{text}</p>")),
        ]
        articles, _ = support.read(BLOG, blog_pages([posts]))
        self.assertTrue(articles[0]["body"].startswith("A made-up crew boils kettles."))
        self.assertTrue(articles[0]["body"].endswith("A note to keep."))
        self.assertTrue(articles[1]["body"].startswith("A note to keep."))

    def test_the_ai_tag_needs_the_topic_and_the_words(self):
        about = post("Guarding a chatbot", text="How to test an AI assistant.")
        passing = post("A flaw in a web server", text="Update your servers.")
        elsewhere = post("Agents at work", text="An AI story from another topic.")
        articles, _ = support.read(
            BLOG, blog_pages([[about, passing, elsewhere]], ai=[about, passing])
        )
        tagged = [a["title"] for a in articles if "ai-security" in product_ids(a)]
        self.assertEqual(tagged, ["Guarding a chatbot"])

    def test_posts_about_an_analyst_award_are_dropped(self):
        awards = [
            "Microsoft named a Leader in an Example Magic Quadrant\u2122 for Things",
            "Microsoft named an Overall Leader in the Example Leadership Compass",
            "The Total Economic Impact of an example",
            "The Example Forrester Wave: what it means",
        ]
        kept = ["A leader in every team", "How a ransomware crew named its leader"]
        articles, result = support.read(
            BLOG, blog_pages([[post(title) for title in awards + kept]])
        )
        self.assertEqual([a["title"] for a in articles], kept)
        self.assertEqual(result.dropped["filter"], len(awards))

    def test_a_topic_page_that_fails_fails_the_source(self):
        # The last run's items then stay, with the kinds they had.
        for url in (THREAT_TOPIC_URL, f"{AI_TOPIC_URL}?paged=2"):
            with self.subTest(url=url):
                pages = blog_pages([[post("One")]]) | {
                    url: Fetched(url, status=503, error="HTTP 503")
                }
                articles, result = support.read(BLOG, pages)
                self.assertEqual((articles, result.status), ([], "error"))


class SecurityResponseCenter(unittest.TestCase):
    PAGES = {
        MSRC.url: support.fixture("microsoft_msrc.xml"),
        KEV_URL: support.fixture("microsoft_kev.json"),
        MSRC_RELEASES_URL: support.fixture("microsoft_releases.json"),
    }

    def setUp(self):
        self.articles, self.result = support.read(MSRC, self.PAGES)
        self.by_title = {a["title"]: a for a in self.articles}

    def test_what_is_kept(self):
        self.assertEqual(
            list(self.by_title),
            [
                "ADV269001 Example advisory on a protocol (CVE-2026-900009)",
                "CVE-2026-900001 Example Server Remote Code Execution Vulnerability",
                "Microsoft security updates, December 2026",
                "CVE-2026-900004 Example Mail Spoofing Vulnerability",
            ],
        )
        self.assertEqual({a["kind"] for a in self.articles}, {"advisory"})

    def test_one_row_for_an_id_whatever_its_revisions(self):
        row = self.by_title[
            "CVE-2026-900001 Example Server Remote Code Execution Vulnerability"
        ]
        self.assertEqual(row["published"], "2026-12-08T16:00:00+00:00")
        self.assertEqual(row["updated"], "2026-12-23T16:00:00+00:00")
        self.assertEqual(
            row["summary"],
            "A made-up flaw lets an attacker run code on Example Server.",
        )
        self.assertEqual(self.result.dropped["duplicate"], 2)

    MAIL = "CVE-2026-900004 Example Mail Spoofing Vulnerability"

    def test_a_revision_does_not_date_or_describe_the_flaw(self):
        # The window holds the revision of 7 December and nothing before it. CISA had listed the
        # flaw on 25 November, so it was public by then.
        row = self.by_title[self.MAIL]
        self.assertEqual(row["published"], "2026-11-25T00:00:00+00:00")
        self.assertTrue(row["date_only"])
        self.assertEqual(row["updated"], "2026-12-07T16:00:00+00:00")
        self.assertEqual(row["summary"], "The catalogue's text for Example Mail.")

    def test_a_revision_that_came_before_the_listing_gives_the_date(self):
        catalogue = json.loads(self.PAGES[KEV_URL])
        for entry in catalogue["vulnerabilities"]:
            entry["dateAdded"] = "2026-12-20"
        pages = self.PAGES | {KEV_URL: json.dumps(catalogue)}
        articles, _ = support.read(MSRC, pages)
        row = next(a for a in articles if a["title"] == self.MAIL)
        self.assertEqual(row["published"], "2026-12-07T16:00:00+00:00")
        self.assertNotIn("updated", row)

    def test_one_bad_row_in_the_catalogue_costs_only_itself(self):
        catalogue = json.loads(self.PAGES[KEV_URL])
        catalogue["vulnerabilities"] += [{"cveID": "CVE-2026-900008"}, {}]
        pages = self.PAGES | {KEV_URL: json.dumps(catalogue)}
        articles, result = support.read(MSRC, pages)
        self.assertEqual((len(articles), result.status), (len(self.articles), "ok"))

    def test_an_advisory_loses_its_markdown(self):
        row = self.articles[0]
        self.assertTrue(
            row["summary"].startswith(
                "A weakness in CVE-2026-900009 affects an example protocol. What to do "
                "Turn it off. Then set Example to 0:"
            )
        )
        self.assertNotRegex(row["body"], r"[#*`]|\]\(|--")
        self.assertIn("\n\nWhat to do\n\n", row["body"])
        self.assertEqual(
            row["links"],
            [
                {
                    "label": "CVE-2026-900009",
                    "url": "https://www.cve.org/CVERecord?id=CVE-2026-900009",
                }
            ],
        )

    def test_the_monthly_release_has_a_date_and_no_time(self):
        row = self.by_title["Microsoft security updates, December 2026"]
        self.assertEqual(row["published"], "2026-12-08T00:00:00+00:00")
        self.assertTrue(row["date_only"])
        self.assertNotIn("updated", row)
        self.assertEqual(
            row["link"],
            "https://msrc.microsoft.com/update-guide/releaseNote/2026-Dec",
        )
        self.assertTrue(
            row["summary"].startswith("The monthly security release of 8 December 2026")
        )

    def test_no_document_of_a_month_is_downloaded(self):
        ctx = support.make_ctx(self.PAGES)
        MSRC.handler(MSRC, ctx.fetch(MSRC.url), ctx)
        self.assertEqual(set(ctx.asked), {MSRC.url, KEV_URL, MSRC_RELEASES_URL})

    def test_a_download_that_fails_or_changes_fails_the_source(self):
        for url in (KEV_URL, MSRC_RELEASES_URL):
            for body in (
                Fetched(url, status=500, error="HTTP 500"),
                "<html></html>",
                "[]",
                json.dumps({"value": [{}], "vulnerabilities": [{}]}),
            ):
                with self.subTest(url=url, body=str(body)[:30]):
                    articles, result = support.read(MSRC, self.PAGES | {url: body})
                    self.assertEqual((articles, result.status), ([], "error"))
                    self.assertNotEqual(result.detail, "")


class Boards(unittest.TestCase):
    def board(self, source_id, *posts):
        rows = [
            (title, f"https://example.com/{n}", "20 Dec 2026 10:00:00 GMT", text)
            for n, (title, text) in enumerate(posts)
        ]
        return support.read(BY_ID[source_id], support.rss(*rows))

    def test_sign_ups_are_dropped_from_every_board(self):
        articles, result = self.board(
            "entra_blog",
            ("Ask the experts anything, live on Tuesday", "Questions."),
            ("New Security Skilling Sessions", "Courses."),
            ("Deep dives: join our webinar series", "Dates."),
            ("Sign up for the circle", "Join."),
            ("Plan your agenda", "Rooms."),
            ("A new sign-in log", "It has a column."),
        )
        self.assertEqual([a["title"] for a in articles], ["A new sign-in log"])
        self.assertEqual(result.dropped["filter"], 5)

    def test_a_mixed_board_keeps_posts_on_a_product(self):
        for source_id in ("core_infra_security", "security_community"):
            with self.subTest(source=source_id):
                articles, result = self.board(
                    source_id,
                    ("Purview labels by script", "How to."),
                    ("Moving a SQL Server cluster", "How to."),
                    ("A diagram update", "New risks from a threat actor."),
                    ("Join a mentoring group", "Become an AI security engineer."),
                )
                self.assertEqual(
                    [(a["title"], product_ids(a)) for a in articles],
                    [("Purview labels by script", ["purview"])],
                )
                self.assertEqual(result.dropped["filter"], 3)

    def test_the_defender_blog_is_tagged_by_what_a_post_names(self):
        articles, _ = self.board(
            "defender_xdr",
            ("What is new in endpoint security", "A threat actor needs a browser."),
            ("Tuning Defender for Identity", "How to."),
            ("Hunting for Purview events in Microsoft Defender", "How to."),
            ("Ransomware in numbers", "Counts."),
        )
        self.assertEqual(
            [product_ids(a) for a in articles],
            [
                ["defender-xdr"],
                ["defender-identity"],
                ["defender-xdr", "purview"],
                ["threat-intelligence"],
            ],
        )

    def test_the_new_boards_store_no_text(self):
        text = "A made-up sentence of a post. " * 40
        for source_id, tag in {
            "entra_blog": "entra",
            "exposure_management": "exposure-management",
            "security_community": "sentinel",
        }.items():
            with self.subTest(source=source_id):
                articles, _ = self.board(source_id, ("Microsoft Sentinel tips", text))
                self.assertEqual(product_ids(articles[0]), [tag])
                self.assertNotIn("body", articles[0])
                self.assertNotIn("links", articles[0])


class Changes(unittest.TestCase):
    @staticmethod
    def item(title, link, categories, text="A made-up change."):
        tags = "".join(f"<category>{name}</category>" for name in categories)
        return (
            f"<item><guid isPermaLink='false'>1</guid><link>{link}</link>{tags}"
            f"<title>{title}</title><description>{text}</description>"
            "<pubDate>Mon, 21 Dec 2026 17:59:04 Z</pubDate></item>"
        )

    def read(self, source_id, *items):
        body = (
            '<?xml version="1.0"?><rss version="2.0"><channel><title>Updates</title>'
            f"{''.join(items)}</channel></rss>"
        )
        return support.read(BY_ID[source_id], body)

    def test_azure_updates_by_the_names_the_feed_uses(self):
        kept = ("Security", "Key Vault", "Azure Private Link", "Retirements")
        for name in kept + ("Databases", "Virtual Network"):
            with self.subTest(category=name):
                item = self.item("One", "https://example.com/1", ["Launched", name])
                articles, _ = self.read("azure_updates", item)
                self.assertEqual(len(articles), int(name in kept))

    def test_azure_updates_lose_the_marks_of_the_feed(self):
        cut = "A complete sentence. " + "word " * 46 + "wor"
        whole = "word " * 52 + "end."
        articles, _ = self.read(
            "azure_updates",
            self.item(
                "[Launched] Generally Available: One",
                "https://example.com/1",
                ["Security"],
                cut,
            ),
            self.item(
                "Retirement: Two [old] ends",
                "https://example.com/2",
                ["Security"],
                whole,
            ),
        )
        self.assertEqual(
            [a["title"] for a in articles],
            ["Generally Available: One", "Retirement: Two [old] ends"],
        )
        self.assertTrue(articles[0]["summary"].endswith("word word..."))
        self.assertEqual(articles[1]["summary"], whole)

    def test_no_description_takes_long(self):
        for source_id, text in (
            ("azure_updates", "(" * 200_000),
            ("msrc", "[" * 200_000),
        ):
            started = time.monotonic()
            if source_id == "msrc":
                _markdown_as_html(text)
            else:
                item = self.item("One", "https://example.com/1", ["Security"], text)
                self.read(source_id, item)
            self.assertLess(time.monotonic() - started, 5)

    def test_the_roadmap_by_the_names_it_uses(self):
        for name, count in {
            "Microsoft 365 Defender": 1,
            "Microsoft Purview": 1,
            "Microsoft Entra": 1,
            "Microsoft Teams": 0,
            "Microsoft Copilot (Microsoft 365)": 0,
        }.items():
            with self.subTest(category=name):
                item = self.item("One", "https://example.com/1", [name, "Web"])
                articles, _ = self.read("m365_roadmap", item)
                self.assertEqual(len(articles), count)


class RetiredSources(unittest.TestCase):
    def test_their_ids_are_not_used_again(self):
        self.assertFalse(set(RETIRED_IDS) & {source.id for source in ALL_SOURCES})


if __name__ == "__main__":
    unittest.main()

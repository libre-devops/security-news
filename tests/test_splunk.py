"""The Splunk sources, on made-up feeds in the shape of the real ones."""

import json
import time
import unittest
from datetime import timedelta

import support
from newsfeed.sources import splunk
from newsfeed.text import cve_ids

ADVISORIES, STORIES, RELEASES, ENTERPRISE = splunk.SOURCES


def titles(articles):
    return [article["title"] for article in articles]


def child_titles(article):
    return [child["title"] for child in article["children"]]


def previous(articles):
    """The last feeds.json, as the next run finds it: no working fields."""
    kept = [{k: v for k, v in a.items() if not k.startswith("_")} for a in articles]
    return {"articles": kept}


class Advisories(unittest.TestCase):
    def setUp(self):
        self.feed = support.fixture("splunk_advisories.xml")
        self.articles, self.result = support.read(ADVISORIES, self.feed)

    def test_a_day_is_one_item_and_a_notice_is_none(self):
        self.assertEqual(
            titles(self.articles),
            [
                (
                    "SVD-2026-9301: Vulnerability in Teapot (CVE-2026-900001) on Splunk Products"
                    " - December 2026"
                ),
                "Splunk security advisories: 7 published on 18 November 2026",
                "Splunk security advisories: 2 published on 14 October 2026",
            ],
        )
        self.assertEqual(self.result.read, 11)
        self.assertEqual(self.result.dropped["filter"], 1)

    def test_a_single_advisory_stays_as_it_is(self):
        single = self.articles[0]
        self.assertEqual(
            single["link"], "https://advisory.splunk.com/advisories/SVD-2026-9301"
        )
        self.assertEqual(
            single["summary"], "Which products use the made-up Teapot library."
        )
        self.assertNotIn("children", single)

    def test_midnight_in_the_feed_is_a_date_with_no_time(self):
        self.assertTrue(all(article["date_only"] for article in self.articles))
        self.assertEqual(self.articles[1]["published"], "2026-11-18T00:00:00+00:00")

    def test_the_link_of_a_batch_carries_its_date(self):
        self.assertEqual(
            self.articles[1]["link"], "https://advisory.splunk.com/#2026-11-18"
        )

    def test_splunks_own_flaws_come_first_and_package_updates_last(self):
        numbers = [title[9:13] for title in child_titles(self.articles[1])]
        self.assertEqual(
            numbers, ["9204", "9205", "9207", "9202", "9203", "9206", "9208"]
        )

    def test_the_children_keep_the_real_titles_and_links(self):
        self.assertEqual(
            self.articles[1]["children"][4],
            {
                "title": "SVD-2026-9203: Vulnerabilities in Biscuit (CVE-2026-900002, "
                "CVE-2026-900003) affecting Splunk Products - November 2026",
                "link": "https://advisory.splunk.com/advisories/SVD-2026-9203",
            },
        )

    def test_the_cve_ids_in_the_titles_reach_the_enrichment(self):
        self.assertEqual(
            cve_ids(*child_titles(self.articles[1])),
            ["CVE-2026-900002", "CVE-2026-900003"],
        )

    def test_the_summary_counts_and_names_the_products(self):
        self.assertEqual(
            self.articles[1]["summary"],
            "5 advisories for Splunk products, 2 third-party package updates. "
            "Covers Splunk Enterprise and Kettle.",
        )
        self.assertEqual(
            self.articles[2]["summary"],
            "2 third-party package updates. Covers Splunk Saucer and Kettle.",
        )

    def test_one_of_a_kind_is_in_the_singular(self):
        day = "Wed, 09 Dec 2026 00:00:00 +0000"
        link = "https://advisory.splunk.com/advisories/SVD-2026-"
        feed = support.rss(
            ("SVD-2026-1: Security Hardening in Splunk Kettle", f"{link}1", day),
            ("SVD-2026-2: Third-Party Package Updates in Splunk", f"{link}2", day),
        )
        (article,), _ = support.read(ADVISORIES, feed)
        self.assertEqual(
            article["summary"],
            "1 advisory for Splunk products, 1 third-party package update. "
            "Covers Splunk Kettle.",
        )

    DAY = "Wed, 09 Dec 2026 00:00:00 +0000"
    PACKAGES = "Splunk remedied CVEs in third-party packages in Splunk"

    def day(self, *advisories):
        """One day's advisories, each a title and a text, as the feed has them."""
        rows = [
            (f"SVD-2026-{number}: {title}", f"https://example.com/{number}", self.DAY)
            + ((f"&lt;p&gt;{text}&lt;/p&gt;",) if text else ())
            for number, (title, text) in enumerate(advisories, 1)
        ]
        return support.rss(*rows)

    def test_the_summary_gives_the_versions_to_update_to(self):
        feed = self.day(
            ("Vulnerability in Java (CVE-2026-1) on Splunk Products", "Splunk looks."),
            ("Security Vulnerabilities in Splunk Enterprise", "Splunk fixed several."),
            (
                "Security Vulnerability in Splunk Kettle",
                "In Splunk Kettle versions below 1.2.1, Splunk Kettle could boil over.",
            ),
            ("Security Vulnerabilities in Splunk Saucer - May 2026", "Several flaws."),
            (
                "Third-Party Package Updates in Splunk Enterprise",
                f"{self.PACKAGES} Enterprise versions 20.6.1, 20.4.5, and 19.4.17 or higher.",
            ),
            (
                "Third-Party Package Updates in Splunk Universal Forwarder",
                f"{self.PACKAGES} Universal Forwarder versions 20.6.1, 20.4.5 and 19.4.17"
                " or higher.",
            ),
            (
                "Third-Party Package Updates in Splunk Teapot",
                f"{self.PACKAGES} Teapot version 8.8.0, and higher.",
            ),
        )
        [article], _ = support.read(ADVISORIES, feed)
        self.assertEqual(
            article["summary"],
            "4 advisories for Splunk products, 3 third-party package updates. Updated "
            "versions: Splunk Kettle 1.2.1; Enterprise and Universal Forwarder 20.6.1, "
            "20.4.5 and 19.4.17; Teapot 8.8.0. Also covers Splunk Saucer.",
        )

    def test_two_versions_of_one_line_are_told_as_the_later(self):
        feed = self.day(
            *(
                ("Security Hardening in Splunk Enterprise", f"In Splunk Enterprise {v}")
                for v in ("versions 20.4.9, 19.4.2.", "versions 20.4.10 and 19.4.1.")
            )
        )
        [article], _ = support.read(ADVISORIES, feed)
        self.assertIn("Splunk Enterprise 20.4.10 and 19.4.2.", article["summary"])

    def test_the_versions_stay_as_a_batch_leaves_the_feed(self):
        texts = [
            (
                f"Security Hardening in Splunk {name}",
                f"In Splunk {name} version 1.{n}.0",
            )
            for n, name in enumerate(("Kettle.", "Saucer.", "Teapot."), 1)
        ]
        texts = [(title.rstrip("."), text) for title, text in texts]
        whole, _ = support.read(ADVISORIES, self.day(*texts))
        rest, _ = support.read(
            ADVISORIES, self.day(*texts[:1]), previous=previous(whole)
        )
        self.assertEqual(len(rest[0]["children"]), 3)
        self.assertEqual(rest[0]["summary"], whole[0]["summary"])

    def test_no_text_takes_long(self):
        for mark in ("in Splunk ", "in Splunk a versions 1.2, ", "1.2, "):
            started = time.monotonic()
            splunk._fixed_versions([mark * (200_000 // len(mark))])
            self.assertLess(time.monotonic() - started, 5)

    def test_an_entry_with_no_date_or_no_good_link_is_dropped(self):
        day = "Wed, 09 Dec 2026 00:00:00 +0000"
        feed = support.rss(
            ("SVD-2026-1: One", "https://advisory.splunk.com/1", day),
            ("SVD-2026-2: Two", "https://advisory.splunk.com/2", ""),
            ("SVD-2026-3: Three", "javascript:alert(3)", day),
        )
        articles, result = support.read(ADVISORIES, feed)
        self.assertEqual(titles(articles), ["SVD-2026-1: One"])
        self.assertEqual((result.dropped["no_date"], result.dropped["invalid"]), (1, 1))

    def test_a_batch_stays_whole_as_it_leaves_the_feed(self):
        items = self.feed.decode().split("<item>")
        shorter = "<item>".join(items[:6]) + "</channel></rss>"  # ends inside the batch
        articles, _ = support.read(
            ADVISORIES, shorter, previous=previous(self.articles)
        )
        self.assertEqual(titles(articles), titles(self.articles))
        self.assertEqual(articles[1]["children"], self.articles[1]["children"])

    def test_an_advisory_taken_back_from_the_middle_is_not_kept(self):
        items = self.feed.decode().split("<item>")
        without = "<item>".join(items[:1] + items[2:])  # the newest one has gone
        articles, _ = support.read(
            ADVISORIES, without, previous=previous(self.articles)
        )
        self.assertEqual(titles(articles), titles(self.articles)[1:])

    def test_an_old_notice_does_not_come_back_from_the_last_file(self):
        notice = self.articles[0] | {
            "title": "SVD-2026-1: Advance Notice of Publication of Splunk Security Advisories",
            "link": "https://advisory.splunk.com/advisories/SVD-2026-1",
            "published": "2026-10-10T00:00:00+00:00",
        }
        articles, _ = support.read(ADVISORIES, self.feed, previous=previous([notice]))
        self.assertEqual(titles(articles), titles(self.articles))


class Stories(unittest.TestCase):
    def setUp(self):
        self.articles, self.result = support.read(
            STORIES, support.fixture("splunk_stories.xml")
        )

    def test_an_old_story_with_a_recent_pubdate_is_not_news(self):
        self.assertNotIn("Old Teapot Worm", titles(self.articles))
        self.assertEqual(self.result.dropped["window"], 1)

    def test_an_item_with_no_created_date_is_dropped_and_counted(self):
        self.assertEqual(
            titles(self.articles), ["Kettle Loader", "Saucer2Shell - CVE-2026-900012"]
        )
        self.assertEqual(self.result.dropped["no_date"], 2)

    def test_the_date_is_the_day_it_was_written(self):
        first, second = self.articles
        self.assertEqual(first["published"], "2026-12-10T00:00:00+00:00")
        self.assertEqual(first["updated"], "2026-12-12T00:00:00+00:00")
        self.assertTrue(first["date_only"])
        self.assertNotIn("updated", second)

    def test_the_summary_is_the_description_and_nothing_else(self):
        self.assertEqual(self.articles[1]["summary"], "Uploads that end in a shell.")
        summary = self.articles[0]["summary"]
        self.assertTrue(
            summary.startswith(
                "This story covers Kettle Loader (CVE-2026-900010), which isn't real."
            )
        )
        self.assertNotIn("Why it matters", summary)

    def test_the_author_comes_from_the_record(self):
        self.assertEqual(self.articles[0]["author"], "Ada Example, Splunk")

    def test_the_body_puts_the_heading_on_its_own_line(self):
        self.assertTrue(
            self.articles[0]["body"].endswith(
                "\n\nWhy it matters\n\nA boiled server is hard to cool. CVE-2026-900011 is used"
                " as well.\n\nIt comes back after a restart."
            )
        )
        self.assertEqual(
            cve_ids(self.articles[0]["_text"]), ["CVE-2026-900010", "CVE-2026-900011"]
        )

    def test_a_feed_with_no_created_dates_at_all_is_a_fault(self):
        feed = support.rss(
            (
                "Analytics Story: One",
                "https://example.com/1",
                "Mon, 21 Dec 2026",
                "Text",
            )
        )
        articles, result = support.read(STORIES, feed)
        self.assertEqual((articles, result.status), ([], "error"))


class Releases(unittest.TestCase):
    def setUp(self):
        self.articles, self.result = support.read(
            RELEASES, support.fixture("splunk_releases.json")
        )

    def test_the_title_says_what_was_released(self):
        self.assertEqual(
            titles(self.articles),
            [
                f"Splunk security content (ESCU) {v}"
                for v in ("7.2.0", "7.1.1", "7.1.0")
            ],
        )
        # One is not a version, and one is not finished.
        self.assertEqual((self.result.read, self.result.dropped["filter"]), (5, 2))

    def test_an_answer_that_is_not_the_list(self):
        for body, status in (
            ('{"message": "API rate limit exceeded"}', "error"),
            ("[1]", "error"),
            ("<html>", "error"),
            ("[]", "empty"),
            ('[{"tag_name": "v1.0"}]', "error"),
        ):
            with self.subTest(body=body):
                articles, result = support.read(RELEASES, body)
                self.assertEqual((articles, result.status), ([], status))

    def test_the_summary_is_the_counts(self):
        self.assertEqual(
            [article["summary"] for article in self.articles],
            [
                "2 new analytic stories, 12 new analytics, 1 updated analytic.",
                "6 new analytics.",
                "",
            ],
        )
        self.assertEqual(
            self.articles[0]["counts"],
            {"new_stories": 2, "new_analytics": 12, "updated_analytics": 1},
        )
        self.assertNotIn("counts", self.articles[2])

    def test_the_children_are_the_new_stories_alone(self):
        self.assertEqual(
            self.articles[0]["children"],
            [
                {
                    "title": "Kettle Loader",
                    "link": "https://research.splunk.com/stories/kettle_loader/",
                },
                {
                    "title": "Saucer2Shell - CVE-2026-900012",
                    "link": "https://research.splunk.com/stories/"
                    "saucer2shell_-_cve-2026-900012/",
                },
            ],
        )
        self.assertNotIn("children", self.articles[1])

    def test_a_story_link_is_the_one_the_site_answers_to(self):
        for name, slug in {
            "Kettle's $aucer Set": "kettles_aucer_set",
            "Tea 2.0 - CVE-2026-1": "tea_2.0_-_cve-2026-1",
        }.items():
            self.assertEqual(
                splunk._story_link(name), f"https://research.splunk.com/stories/{slug}/"
            )

    def test_nothing_is_kept_of_the_notes(self):
        # An updated detection for an old flaw must not mark the release as being about it.
        for article in self.articles:
            self.assertEqual(article["_text"], "")
            self.assertNotIn("body", article)
            self.assertEqual(article["author"], "Splunk")

    def test_the_time_is_the_release_time(self):
        self.assertEqual(self.articles[0]["published"], "2026-12-18T00:17:23+00:00")
        self.assertNotIn("date_only", self.articles[0])


class Enterprise(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(support.fixture("splunk_enterprise.json"))
        self.lines = self.data["result"]["releases"]
        self.articles, self.result = self.read()

    def read(self, **options):
        return support.read(ENTERPRISE, json.dumps(self.data), **options)

    def test_one_item_a_day_and_one_for_the_end_of_support(self):
        self.assertEqual(
            [
                (article["published"][:10], article["title"])
                for article in self.articles
            ],
            [
                ("2026-12-23", "Splunk Enterprise 20.9.3 released"),
                ("2026-12-22", "Splunk Enterprise 20.4.7 and 19.4.12 released"),
                ("2026-12-18", "Splunk Enterprise 20.10.0 released"),
                ("2026-12-16", "Splunk Enterprise 19.4: support ended"),
            ],
        )
        self.assertTrue(all(article["date_only"] for article in self.articles))

    def test_the_versions_are_in_number_order_newest_first(self):
        for line in self.lines[:4]:
            line["latest"]["date"] = "2026-12-22"
        articles, _ = self.read()
        self.assertEqual(
            articles[0]["title"],
            "Splunk Enterprise 20.10.0, 20.9.3, 20.4.7 and 19.4.12 released",
        )

    def test_the_summary_says_when_support_ends(self):
        self.assertEqual(
            [article["summary"] for article in self.articles],
            [
                "Support ends on 30 September 2028 for 20.9.",
                (
                    "Support ends on 18 May 2028 for 20.4. Support ended on 16 December 2026"
                    " for 19.4."
                ),
                "20.10 is a new release line. Support ends on 18 December 2028 for 20.10.",
                (
                    "19.4.12 is the newest version of 19.4. Still supported: 20.10, 20.9 and"
                    " 20.4."
                ),
            ],
        )

    def test_the_links_go_to_the_release_notes_where_there_are_some(self):
        self.assertEqual(
            [article["link"] for article in self.articles],
            [
                "https://help.splunk.com/example/20.9/#20.9.3",
                "https://endoflife.date/splunk#2026-12-22",
                "https://help.splunk.com/example/20.10/#20.10.0",
                "https://endoflife.date/splunk#19.4",
            ],
        )
        self.assertEqual(
            self.articles[1]["children"],
            [
                {
                    "title": "Splunk Enterprise 20.4.7 release notes",
                    "link": "https://help.splunk.com/example/20.4/#20.4.7",
                },
                {
                    "title": "Splunk Enterprise 19.4.12 release notes",
                    "link": "https://endoflife.date/splunk#19.4.12",
                },
            ],
        )
        self.assertNotIn("children", self.articles[0])

    def test_the_reader_is_told_whose_data_it_is(self):
        for article in self.articles:
            self.assertIn("endoflife.date", article["source"])
            self.assertEqual(article["vendor"], "endoflife.date")
            self.assertEqual(article["source_group"], "Splunk")

    def test_a_version_stays_after_the_next_one_replaces_it_in_the_data(self):
        self.lines[2]["latest"] |= {"name": "20.4.8", "date": "2026-12-30"}
        articles, _ = self.read(
            now=support.NOW + timedelta(days=6), previous=previous(self.articles)
        )
        self.assertEqual(
            titles(articles)[:3],
            [
                "Splunk Enterprise 20.4.8 released",
                "Splunk Enterprise 20.9.3 released",
                "Splunk Enterprise 20.4.7 and 19.4.12 released",
            ],
        )
        self.assertEqual(articles[2]["children"], self.articles[1]["children"])

    def test_a_date_put_right_in_the_data_moves_the_version(self):
        self.lines[1]["latest"]["date"] = "2026-12-21"
        articles, _ = self.read(previous=previous(self.articles))
        self.assertEqual(
            [a["published"][:10] for a in articles if "20.9.3" in a["title"]],
            ["2026-12-21"],
        )

    def test_a_release_that_is_only_planned_is_not_news(self):
        self.assertFalse([a for a in self.articles if "21.0" in a["title"]])

    def test_a_row_that_cannot_be_read_costs_only_itself(self):
        self.lines += [{"name": "18.0"}, None, self.lines[0] | {"name": "next"}]
        articles, result = self.read()
        self.assertEqual(titles(articles), titles(self.articles))
        self.assertEqual(result.dropped["invalid"], 3)

    def test_an_answer_of_another_shape_is_an_error(self):
        for body in (
            "[]",
            "{}",
            '{"result": []}',
            '{"result": {"releases": []}}',
            "<p>",
        ):
            with self.subTest(body=body):
                articles, result = support.read(ENTERPRISE, body)
                self.assertEqual((articles, result.status), ([], "error"))


class Rules(unittest.TestCase):
    def test_what_is_never_read(self):
        urls = {source.url for source in splunk.SOURCES}
        self.assertEqual(len(urls), 4)
        for address in (
            "https://advisory.splunk.com/advisories.json",
            "https://research.splunk.com/index.xml",
            # GitHub's robots.txt asks automated readers to stay off every .atom address.
            "https://github.com/splunk/security_content/releases.atom",
            "https://www.splunk.com/en_us/blog/article-index.json",
        ):
            self.assertNotIn(address, urls)

    def test_only_the_apache_text_is_stored(self):
        self.assertEqual([s.id for s in splunk.SOURCES if s.body], ["splunk_stories"])

    def test_every_item_is_tagged_splunk_and_nothing_else(self):
        for source, name in zip(
            splunk.SOURCES,
            ("advisories.xml", "stories.xml", "releases.json", "enterprise.json"),
            strict=True,
        ):
            articles, _ = support.read(source, support.fixture(f"splunk_{name}"))
            for article in articles:
                self.assertEqual(article["tags"], ["Splunk"])


if __name__ == "__main__":
    unittest.main()

"""A whole run on made-up sources: what is written, what is carried over and when it refuses."""

import contextlib
import gzip
import io
import json
import os
import runpy
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

import support
from newsfeed import feeds, pipeline
from newsfeed.model import EPSS_URL, KEV_URL, SourceEmpty, SourceSkipped, validate

WHEN = "Fri, 18 Dec 2026 09:30:00 GMT"

# What the enrichment downloads in every run.
TABLES = {
    KEV_URL: support.fixture("enrich_kev.json"),
    EPSS_URL: gzip.compress(support.fixture("enrich_epss.csv")),
}


def source(number, **fields):
    return support.make_source(
        **{
            "id": f"source_{number}",
            "name": f"Source {number}",
            "url": f"https://example.com/{number}.xml",
        }
        | fields
    )


def feed(number, *more):
    return support.rss(
        (f"Item {number}", f"https://example.com/item-{number}", WHEN), *more
    )


class Runs(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.out = Path(folder.name) / "data"

    def run_pipeline(self, sources, pages, *, now=support.NOW, **options):
        # The last file is named, so no test reads the site's own data: that changes with every
        # run, and the tests run before each of them.
        previous = pipeline.load_previous(self.out, self.out / "feeds.json")
        ctx = support.make_ctx(TABLES | pages, now=now, previous=previous)
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            code = pipeline.run(sources, ctx, self.out, **options)
        self.printed = printed.getvalue()
        return code

    def written(self):
        return json.loads((self.out / "feeds.json").read_text(encoding="utf-8"))

    def row(self, source_id):
        return next(row for row in self.written()["sources"] if row["id"] == source_id)


class WhatIsWritten(Runs):
    def setUp(self):
        super().setUp()
        self.sources = [
            source(1, body=True),
            source(2, kind="advisory", product="splunk"),
        ]
        self.pages = {
            self.sources[0].url: support.fixture("rss.xml"),
            self.sources[1].url: feed(2),
        }
        self.code = self.run_pipeline(self.sources, self.pages)

    def test_the_top_level(self):
        payload = self.written()
        self.assertEqual(self.code, 0)
        self.assertEqual(
            list(payload),
            [
                "site",
                "schema",
                "lastUpdated",
                "totalArticles",
                "sources",
                "cves",
                "kev",
                "epss",
                "articles",
            ],
        )
        self.assertEqual((payload["site"], payload["schema"]), ("Security News", 2))
        self.assertEqual(payload["lastUpdated"], "2026-12-25T06:00:00+00:00")
        self.assertEqual(payload["totalArticles"], 3)

    def test_the_source_rows(self):
        self.assertEqual(
            self.row("source_2"),
            {
                "id": "source_2",
                "name": "Source 2",
                "vendor": "Example",
                "group": "Research blogs",
                "kind": "advisory",
                "home": "https://example.com/",
                "terms": "Made up for a test",
                "status": "ok",
                "items": 1,
                "newest": "2026-12-18",
                "last_ok": "2026-12-25T06:00:00+00:00",
            },
        )

    def test_articles_are_valid_newest_first_and_carry_no_working_fields(self):
        articles = self.written()["articles"]
        dates = [article["published"] for article in articles]
        self.assertEqual(dates, sorted(dates, reverse=True))
        for article in articles:
            self.assertEqual(validate(article), [])
            self.assertIn("first_seen", article)
            self.assertFalse([name for name in article if name.startswith("_")])
            self.assertNotIn(None, article.values())

    def test_one_article_to_a_line(self):
        lines = (self.out / "feeds.json").read_text(encoding="utf-8").splitlines()
        start = lines.index('"articles":[')
        rows = [json.loads(line.rstrip(",")) for line in lines[start + 1 : start + 4]]
        self.assertEqual(rows, self.written()["articles"])

    def test_the_rss_file_is_a_feed_with_every_article(self):
        answer = support.answer(
            "https://example.com/feed.xml", (self.out / "feed.xml").read_bytes()
        )
        titles = [entry["title"] for entry in feeds.parse_feed(answer).entries]
        self.assertEqual(
            titles, [article["title"] for article in self.written()["articles"]]
        )

    def test_no_part_file_is_left(self):
        self.assertEqual([p.name for p in self.out.rglob("*.part")], [])

    def test_a_second_run_keeps_first_seen_and_stamps_what_is_new(self):
        later = support.NOW + timedelta(hours=6)
        new = ("New", "https://example.com/new", "Fri, 25 Dec 2026 08:00:00 GMT")
        self.pages[self.sources[1].url] = feed(2, new)
        self.run_pipeline(self.sources, self.pages, now=later)
        seen = {
            article["title"]: article["first_seen"]
            for article in self.written()["articles"]
        }
        self.assertEqual(seen["Item 2"], "2026-12-18T09:30:00+00:00")
        self.assertEqual(seen["New"], later.isoformat())
        self.assertIn("Added: 1", self.printed)
        self.assertIn("  + New", self.printed)


class Duplicates(Runs):
    def test_the_source_that_comes_first_keeps_the_link(self):
        sources = [source(1), source(2)]
        self.run_pipeline(sources, {sources[0].url: feed(1), sources[1].url: feed(1)})
        self.assertEqual(
            [a["source_id"] for a in self.written()["articles"]], ["source_1"]
        )
        self.assertEqual(
            (self.row("source_1")["items"], self.row("source_2")["items"]), (1, 0)
        )

    def test_a_link_two_sources_hold_is_counted_on_the_second(self):
        sources = [source(1), source(2)]
        ctx = support.make_ctx({s.url: feed(1) for s in sources})
        fresh = {s.id: pipeline.run_source(s, ctx) for s in sources}
        self.assertEqual(len(pipeline.merge(sources, fresh, ctx)), 1)
        counted = [ctx.results[s.id].dropped["duplicate"] for s in sources]
        self.assertEqual(counted, [0, 1])


class CarryOver(Runs):
    def setUp(self):
        super().setUp()
        self.sources = [source(n) for n in range(1, 5)]
        self.pages = {s.url: feed(n) for n, s in enumerate(self.sources, 1)}
        self.run_pipeline(self.sources, self.pages)

    def titles(self):
        return sorted(article["title"] for article in self.written()["articles"])

    def test_a_source_that_fails_keeps_its_items_and_its_last_good_time(self):
        del self.pages[self.sources[1].url]
        later = support.NOW + timedelta(days=1)
        self.assertEqual(self.run_pipeline(self.sources, self.pages, now=later), 0)
        self.assertEqual(self.titles(), ["Item 1", "Item 2", "Item 3", "Item 4"])
        row = self.row("source_2")
        self.assertEqual(
            (row["status"], row["detail"], row["items"]), ("error", "HTTP 404", 1)
        )
        self.assertEqual(row["last_ok"], support.NOW.isoformat())
        self.assertEqual(self.row("source_1")["last_ok"], later.isoformat())

    def test_so_does_one_that_comes_back_empty_or_is_skipped(self):
        def skip(*_):
            raise SourceSkipped("not today")

        self.pages[self.sources[1].url] = support.fixture("gone.xml")
        self.sources[2] = source(3, handler=skip)
        self.run_pipeline(self.sources, self.pages)
        self.assertEqual(self.titles(), ["Item 1", "Item 2", "Item 3", "Item 4"])
        self.assertEqual(self.row("source_2")["status"], "empty")
        self.assertEqual(self.row("source_3")["status"], "skipped")

    def test_carried_items_still_age_out(self):
        fresh = support.rss(
            ("New", "https://example.com/new", "Sun, 17 Jan 2027 09:00:00 GMT")
        )
        pages = {self.sources[0].url: fresh, self.sources[2].url: fresh}
        self.run_pipeline(self.sources, pages, now=support.NOW + timedelta(days=24))
        self.assertEqual(self.titles(), ["New"])

    def test_a_carried_day_has_the_whole_of_its_last_day(self):
        self.pages[self.sources[1].url] = support.rss(
            ("A day", "https://example.com/day", "2026-12-18")
        )
        self.run_pipeline(self.sources, self.pages)
        del self.pages[self.sources[1].url]
        new = ("New", "https://example.com/new", "Sun, 17 Jan 2027 09:00:00 GMT")
        self.pages[self.sources[0].url] = support.rss(new)
        last_day = support.NOW.replace(year=2027, month=1, day=17, hour=18)
        for later, there in ((last_day, True), (last_day + timedelta(hours=6), False)):
            self.run_pipeline(self.sources, self.pages, now=later)
            self.assertEqual("A day" in self.titles(), there)

    def test_a_blog_whose_second_page_fails_brings_nothing_back_as_new(self):
        blog = source(1, url="https://example.com/feed/", pages=3)
        second = f"{blog.url}?paged=2"
        pages = {blog.url: feed(1), second: feed(2)}
        self.run_pipeline([blog, source(9)], pages)
        for number, answers in enumerate(({blog.url: feed(1)}, pages), 1):
            fault = {second: support.Fetched(second, status=500, error="HTTP 500")}
            self.run_pipeline(
                [blog, source(9, url=blog.url + "9")],
                fault | answers | {blog.url + "9": feed(9)},
                now=support.NOW + timedelta(hours=6 * number),
            )
            self.assertIn("Item 2", self.titles())
        seen = {a["title"]: a["first_seen"] for a in self.written()["articles"]}
        self.assertEqual(seen["Item 2"], "2026-12-18T09:30:00+00:00")

    def test_a_source_that_answers_does_not_keep_what_it_dropped(self):
        self.pages[self.sources[1].url] = feed(9)
        self.run_pipeline(self.sources, self.pages)
        self.assertEqual(self.titles(), ["Item 1", "Item 3", "Item 4", "Item 9"])

    def test_an_item_read_today_wins_over_a_carried_one(self):
        del self.pages[self.sources[0].url]
        self.pages[self.sources[1].url] = feed(1)
        self.run_pipeline(self.sources, self.pages)
        owner = {a["title"]: a["source_id"] for a in self.written()["articles"]}
        self.assertEqual(owner["Item 1"], "source_2")

    def test_a_file_from_the_old_script_is_brought_up_to_date(self):
        old = {
            "title": "Old item",
            "link": "https://example.com/old",
            "published": "2026-12-20T09:30:00.123456+00:00",
            "summary": "x" * 303,
            "source": "Old name",
            "source_id": "source_2",
            "source_group": "Official Example",
            "vendor": "Example",
            "board_id": None,
            "products": [
                {"id": "splunk-security", "name": "Splunk Security", "score": 5},
                {"id": "aws-security", "name": "AWS Security", "score": 4},
            ],
            "tags": ["Splunk Security", "AWS Security"],
            "body": "Text",
            "links": [],
        }
        (self.out / "feeds.json").write_text(
            json.dumps({"articles": [old]}), encoding="utf-8"
        )
        self.sources[1] = source(2, product="splunk", kind="advisory")
        del self.pages[self.sources[1].url]
        self.run_pipeline(self.sources, self.pages)
        article = next(
            a for a in self.written()["articles"] if a["title"] == "Old item"
        )
        self.assertEqual(
            (article["kind"], article["source_group"]), ("advisory", "Research blogs")
        )
        self.assertEqual((article["source"], article["tags"]), ("Source 2", ["Splunk"]))
        for name in ("body", "links", "board_id"):
            self.assertNotIn(name, article)


class Refusals(Runs):
    def files(self):
        return {
            path.name: path.read_bytes()
            for path in self.out.rglob("*")
            if path.is_file()
        }

    def test_fewer_than_half_the_sources_writes_nothing(self):
        sources = [source(1), source(2), source(3)]
        self.assertEqual(self.run_pipeline(sources, {sources[0].url: feed(1)}), 1)
        self.assertEqual(self.files(), {})
        self.assertIn("Nothing written: only 1 of 3 sources answered.", self.printed)

    def test_exactly_half_is_enough(self):
        sources = [source(1), source(2)]
        self.assertEqual(self.run_pipeline(sources, {sources[0].url: feed(1)}), 0)

    def test_the_last_good_files_are_left_alone(self):
        sources = [source(1), source(2)]
        self.run_pipeline(sources, {s.url: feed(1) for s in sources})
        before = self.files()
        self.assertEqual(
            self.run_pipeline(sources, {}, now=support.NOW + timedelta(hours=6)), 1
        )
        self.assertEqual(self.files(), before)

    def test_no_articles_writes_nothing(self):
        old = support.rss(
            ("Old", "https://example.com/1", "Thu, 01 Oct 2026 09:00:00 GMT")
        )
        only = source(1)
        self.assertEqual(self.run_pipeline([only], {only.url: old}), 1)
        self.assertEqual(self.files(), {})
        self.assertIn("Nothing written: there are no articles.", self.printed)

    def test_a_dry_run_writes_nothing_and_prints_each_item_on_a_line(self):
        only = source(1)
        text = "First line ::error::made up " + "word " * 40
        pages = {only.url: support.rss(("Item", "https://example.com/1", WHEN, text))}
        self.assertEqual(self.run_pipeline([only], pages, dry_run=True), 0)
        self.assertEqual(self.files(), {})
        [line] = [
            line for line in self.printed.splitlines() if line.startswith("2026-12-18")
        ]
        date, kind, source_id, title, summary = line.split(" | ")
        self.assertEqual(
            (date, kind, source_id, title), ("2026-12-18", "post", "source_1", "Item")
        )
        self.assertLessEqual(len(summary), 100)


class Handlers(Runs):
    def test_a_handler_that_breaks_costs_only_its_own_source(self):
        def broken(*_):
            raise KeyError("::error::made up by the feed")

        sources = [source(1), source(2, handler=broken)]
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": ""}):
            code = self.run_pipeline(sources, {s.url: feed(1) for s in sources})
        self.assertEqual(code, 0)
        row = self.row("source_2")
        self.assertEqual(
            (row["status"], row["detail"]), ("error", "the handler failed (KeyError)")
        )
        self.assertNotIn("::", self.printed)
        self.assertIn("KeyError", self.printed)

    def test_an_invalid_article_is_dropped_and_counted(self):
        def handler(source, fetched, ctx):
            good, bad = (
                dict(a) for a in pipeline.default_handler(source, fetched, ctx) * 2
            )
            bad["kind"] = "news"
            return [bad, good]

        only = source(1, handler=handler)
        ctx = support.make_ctx({only.url: feed(1)})
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            articles = pipeline.run_source(only, ctx)
        self.assertEqual(len(articles), 1)
        self.assertIn("source_1: dropped, kind not valid: Item 1", printed.getvalue())
        self.assertEqual(ctx.results["source_1"].dropped["invalid"], 1)

    def test_an_article_is_checked_again_once_it_is_complete(self):
        only = source(1)
        ctx = support.make_ctx({only.url: feed(1)})
        [article] = pipeline.run_source(only, ctx)
        self.assertEqual(len(pipeline.finish([article], ctx)), 1)
        with contextlib.redirect_stdout(io.StringIO()):
            left = pipeline.finish([article | {"first_seen": "soon"}], ctx)
        self.assertEqual(left, [])
        self.assertEqual(ctx.results["source_1"].dropped["invalid"], 1)


class Report(Runs):
    def test_the_table_has_a_line_for_every_source_in_list_order(self):
        sources = [source(1), source(2), source(3)]
        self.run_pipeline(sources, {s.url: feed(1) for s in sources[:2]})
        lines = self.printed.splitlines()
        start = next(n for n, line in enumerate(lines) if line.startswith("source "))
        self.assertEqual(
            [line.split()[:2] for line in lines[start + 1 : start + 4]],
            [["source_1", "ok"], ["source_2", "ok"], ["source_3", "error"]],
        )

    def test_a_warning_for_each_fault_and_only_in_actions(self):
        def skip(*_):
            raise SourceSkipped("not today")

        def none(*_):
            raise SourceEmpty("no section for this month")

        sources = [
            source(1),
            source(2),
            source(3),
            source(4, handler=skip),
            source(5, handler=none),
        ]
        pages = {s.url: feed(1) for s in sources if s.id != "source_3"}
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            self.run_pipeline(sources, pages)
        self.assertEqual(
            [line for line in self.printed.splitlines() if line.startswith("::")],
            [
                "::warning title=Source error::source_3: HTTP 404",
                "::warning title=Source empty::source_5: no section for this month",
            ],
        )
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": ""}):
            self.run_pipeline(sources, pages)
        self.assertNotIn("::warning", self.printed)

    def test_a_hostile_title_cannot_reach_the_log_as_a_command(self):
        only = source(1)
        title = "```\n::error::made up ##[add-mask]x"
        pages = {only.url: support.rss((title, "https://example.com/1", WHEN, title))}
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            self.run_pipeline([only], pages)
        for mark in ("::", "##[", "```"):
            self.assertNotIn(mark, self.printed)


class Watchdog(unittest.TestCase):
    def test_a_stuck_run_ends_itself_and_says_where(self):
        # Before the job's own limit of 15 minutes, which leaves nothing in the log.
        script = support.ROOT / "scripts" / "fetch_feeds.py"
        with (
            mock.patch("faulthandler.dump_traceback_later") as armed,
            mock.patch.object(pipeline, "main", return_value=0) as main,
            self.assertRaises(SystemExit) as stop,
        ):
            armed.side_effect = lambda *_args, **_options: main.assert_not_called()
            runpy.run_path(str(script), run_name="__main__")
        armed.assert_called_once_with(600, exit=True)
        self.assertEqual(stop.exception.code, 0)


class CommandLine(unittest.TestCase):
    def call(self, *arguments):
        with (
            contextlib.redirect_stdout(io.StringIO()) as printed,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            return pipeline.main(arguments), printed.getvalue()

    def test_list_sources_prints_the_table_and_reads_nothing(self):
        code, printed = self.call("--list-sources")
        self.assertEqual((code, printed.strip()), (0, pipeline.list_sources()))

    def test_list_sources_on_one_source(self):
        table = pipeline.list_sources(
            [source(1, kind="detection", window_days=90, max_entries=5)]
        )
        self.assertEqual(
            table.splitlines()[2],
            "| [Source 1](https://example.com/) | `source_1` | Research blogs | Detections | 90 | 5 "
            "| Made up for a test |",
        )

    def test_an_unknown_id_is_refused(self):
        with self.assertRaises(SystemExit) as stop:
            self.call("--only", "no_such_source")
        self.assertEqual(stop.exception.code, 2)

    def test_a_few_sources_cannot_be_written_over_the_whole_site(self):
        with (
            mock.patch.object(pipeline, "run") as run,
            self.assertRaises(SystemExit) as stop,
        ):
            self.call("--only", "sentinel")
        self.assertEqual(stop.exception.code, 2)
        run.assert_not_called()

    def test_only_and_out_reach_the_run(self):
        with mock.patch.object(pipeline, "run", return_value=0) as run:
            self.call(
                "--only", "splunk_security, sentinel", "--out", "scratch", "--dry-run"
            )
        (sources, _ctx, out), options = run.call_args
        self.assertEqual({s.id for s in sources}, {"splunk_security", "sentinel"})
        self.assertEqual((out, options), (Path("scratch"), {"dry_run": True}))

    def test_the_previous_file_can_be_named(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(pipeline, "run", return_value=0) as run,
        ):
            path = Path(folder) / "last.json"
            path.write_text('{"site": "named"}', encoding="utf-8")
            self.call("--out", "scratch", "--previous", str(path))
        self.assertEqual(run.call_args.args[1].previous, {"site": "named"})

    def test_a_previous_file_that_is_not_there_is_refused(self):
        # Taken for a first run, a mistyped name would lose every first_seen.
        with (
            mock.patch.object(pipeline, "run") as run,
            self.assertRaises(SystemExit) as stop,
        ):
            self.call("--out", "scratch", "--previous", "no-such-file.json")
        self.assertEqual(stop.exception.code, 2)
        run.assert_not_called()


class Previous(unittest.TestCase):
    def test_a_broken_or_missing_file_is_no_previous_run(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.chdir(folder):
            out = Path(folder) / "out"
            self.assertEqual(pipeline.load_previous(out), {})
            out.mkdir()
            (out / "feeds.json").write_text("{broken", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(pipeline.load_previous(out), {})

    def test_a_scratch_folder_starts_from_the_site_s_own_file(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.chdir(folder):
            Path("data").mkdir()
            Path("data/feeds.json").write_text('{"site": "site"}', encoding="utf-8")
            self.assertEqual(pipeline.load_previous(Path("out")), {"site": "site"})
            Path("out").mkdir()
            Path("out/feeds.json").write_text('{"site": "scratch"}', encoding="utf-8")
            self.assertEqual(pipeline.load_previous(Path("out")), {"site": "scratch"})


if __name__ == "__main__":
    unittest.main()

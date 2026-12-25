"""The Message Center as a source. No token is asked for and Graph is never called here."""

import contextlib
import io
import unittest
import urllib.error
from datetime import UTC, datetime
from unittest import mock

import support
from newsfeed import message_center, pipeline
from newsfeed.sources import SOURCES

SOURCE = next(source for source in SOURCES if source.id == "message_center")


def message(number, **changes):
    return {
        "id": f"MC000000{number}",
        "title": f"Made-up change {number}",
        "lastModifiedDateTime": f"2026-12-1{number}T09:30:00Z",
        "services": ["Microsoft Purview"],
        "body": {"content": "<p>A made-up change.</p>"},
    } | changes


class MessageCenter(unittest.TestCase):
    def read(self, graph, token="made-up"):
        ctx = support.make_ctx({}, now=datetime(2026, 12, 22, 6, 0, tzinfo=UTC))
        graph = graph if isinstance(graph, Exception) else [{"value": graph}]
        with (
            mock.patch.object(message_center, "graph_access_token", return_value=token),
            mock.patch.object(message_center, "http_json", side_effect=graph) as call,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            articles = pipeline.run_source(SOURCE, ctx)
        self.assertEqual(ctx.asked, [])
        return articles, ctx.results[SOURCE.id], call

    def test_posts_become_articles_of_kind_change(self):
        articles, result, _ = self.read(
            [message(1), message(2, services=["Microsoft Teams"])]
        )
        self.assertEqual(
            [article["title"] for article in articles], ["Made-up change 1"]
        )
        self.assertEqual(articles[0]["kind"], "change")
        self.assertEqual(articles[0]["source_group"], "Microsoft")
        self.assertEqual(
            (result.status, result.read, result.dropped["filter"]), ("ok", 2, 1)
        )

    def test_the_summary_starts_below_the_notice_and_the_first_heading(self):
        for heading in ("[What and why]", "[What and Why:]", "[Introduction]"):
            for notice in (
                "",
                "Updated December 9, 2026: We moved the dates. Thanks. ",
            ):
                with self.subTest(heading=heading, notice=notice):
                    text = (
                        f"{notice}{heading}Kettles change. [What you need to do]Rest."
                    )
                    [article], _, _ = self.read([message(1, body={"content": text})])
                    self.assertEqual(
                        article["summary"],
                        "Kettles change. [What you need to do]Rest.",
                    )
                    self.assertTrue(article["body"].startswith(notice + heading))

    def test_no_token_is_skipped_and_asks_nothing(self):
        articles, result, call = self.read([], token=None)
        self.assertEqual((articles, result.status), ([], "skipped"))
        call.assert_not_called()

    def test_a_refusal_is_an_error(self):
        refusal = urllib.error.HTTPError(SOURCE.url, 403, "Forbidden", {}, io.BytesIO())
        self.addCleanup(refusal.close)
        _, result, _ = self.read(refusal)
        self.assertEqual(
            (result.status, result.detail), ("error", "HTTP 403 from Microsoft Graph")
        )

    def test_no_answer_is_an_error(self):
        for failure in (urllib.error.URLError("no route"), TimeoutError("timed out")):
            with self.subTest(failure=failure):
                _, result, _ = self.read(failure)
                self.assertEqual(result.status, "error")

    def test_a_post_with_no_date_is_dropped_and_not_dated_today(self):
        undated = message(1, lastModifiedDateTime=None)
        unreadable = message(3, lastModifiedDateTime="last Tuesday")
        articles, result, _ = self.read([undated, message(2), unreadable])
        self.assertEqual(
            [article["title"] for article in articles], ["Made-up change 2"]
        )
        self.assertEqual(result.dropped["no_date"], 2)

    def test_a_post_changed_while_the_run_is_on_is_kept(self):
        now = message(1, lastModifiedDateTime="2026-12-22T06:00:30Z")
        articles, _, _ = self.read([now])
        self.assertEqual(len(articles), 1)


if __name__ == "__main__":
    unittest.main()

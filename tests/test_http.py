"""http.fetch against a stand-in for the connection: nothing here opens a socket."""

import io
import json
import os
import threading
import time
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from unittest import mock
from urllib.response import addinfourl

import support
from newsfeed import http, model
from newsfeed.context import Context


class StandIn(urllib.request.BaseHandler):
    """Answers https requests from a dict of address to (status, headers, body) or exception."""

    handler_order = 100  # before the handler that would open a connection

    def __init__(self, pages):
        self.pages = pages
        self.requests = []

    def https_open(self, request):
        self.requests.append(request)
        page = self.pages[request.full_url]
        if isinstance(page, Exception):
            raise page
        status, headers, body = page
        message = Message()
        for name, value in headers.items():
            message[name] = value
        response = addinfourl(io.BytesIO(body), message, request.full_url, status)
        response.msg = "stand-in"
        return response


def fetch(pages, url="https://example.com/feed", **options):
    stand_in = StandIn(pages)
    opener = urllib.request.build_opener(http.HttpsOnlyRedirects, stand_in)
    with mock.patch.object(http, "_opener", opener):
        return http.fetch(url, **options), stand_in.requests


class Fetch(unittest.TestCase):
    def test_a_good_answer(self):
        page = (200, {"Content-Type": "application/xml"}, b"<rss/>")
        fetched, requests = fetch({"https://example.com/feed": page}, accept="text/xml")
        self.assertTrue(fetched.ok)
        self.assertEqual((fetched.status, fetched.body), (200, b"<rss/>"))
        self.assertEqual(fetched.final_url, "https://example.com/feed")
        self.assertEqual(fetched.content_type, "application/xml")
        self.assertEqual(requests[0].get_header("User-agent"), http.USER_AGENT)
        self.assertEqual(requests[0].get_header("Accept"), "text/xml")

    def test_only_https_is_asked(self):
        for url in (
            "http://example.com/feed",
            "file:///etc/hostname",
            "ftp://example.com/x",
            "",
            "https://",
            "//example.com/feed",
            "https://example.com/a b",
        ):
            with self.subTest(url=url):
                fetched, requests = fetch({}, url)
                self.assertEqual(fetched.error, "refused: not an https address")
                self.assertEqual(requests, [])

    def test_a_redirect_on_https_is_followed(self):
        fetched, _ = fetch(
            {
                "https://example.com/feed": (
                    301,
                    {"Location": "https://example.com/new"},
                    b"",
                ),
                "https://example.com/new": (200, {}, b"moved"),
            }
        )
        self.assertEqual(
            (fetched.body, fetched.final_url), (b"moved", "https://example.com/new")
        )
        self.assertEqual(fetched.url, "https://example.com/feed")

    def test_a_redirect_that_leaves_https_is_refused_before_it_is_asked(self):
        for place in (
            "http://example.com/feed",
            "ftp://example.com/feed",
            "file:///etc/hostname",
        ):
            with self.subTest(place=place):
                page = (302, {"Location": place}, b"")
                fetched, requests = fetch({"https://example.com/feed": page})
                self.assertTrue(fetched.error)
                self.assertEqual(fetched.body, b"")
                self.assertEqual(len(requests), 1)

    def test_an_answer_over_the_cap_is_dropped_whole(self):
        page = (200, {}, b"x" * 1001)
        fetched, _ = fetch({"https://example.com/feed": page}, max_bytes=1000)
        self.assertEqual(fetched.error, "the answer is over 1,000 bytes")
        self.assertEqual(fetched.body, b"")
        page = (200, {}, b"x" * 1000)
        fetched, _ = fetch({"https://example.com/feed": page}, max_bytes=1000)
        self.assertEqual(len(fetched.body), 1000)

    def test_a_slow_drip_is_given_up_on(self):
        with mock.patch.object(
            http.time, "monotonic", side_effect=[0, http.MAX_SECONDS + 1]
        ):
            fetched, _ = fetch({"https://example.com/feed": (200, {}, b"x")})
        self.assertEqual(fetched.error, "timed out")

    def test_an_answer_that_never_starts_is_given_up_on(self):
        # Headers sent a byte at a time: every byte resets the timeout of the connection.
        slow = threading.Event()
        self.addCleanup(slow.set)
        opener = mock.Mock()
        opener.open.side_effect = lambda *_args, **_options: slow.wait(30)
        with (
            mock.patch.object(http, "_opener", opener),
            mock.patch.object(http, "MAX_SECONDS", 0),
        ):
            started = time.monotonic()
            fetched = http.fetch("https://example.com/feed", timeout=0.05)
        self.assertEqual(fetched.error, "timed out")
        self.assertLess(time.monotonic() - started, 10)

    def test_a_fault_of_our_own_is_not_taken_for_a_slow_site(self):
        with self.assertRaises(KeyError):
            fetch({})

    def test_the_github_token_goes_to_its_api_and_nowhere_else(self):
        api = "https://api.github.com/repos/example/example/releases"
        pages = {
            api: (302, {"Location": "https://example.com/feed"}, b""),
            "https://example.com/feed": (200, {}, b"[]"),
            "https://api.github.com.example.com/feed": (200, {}, b"[]"),
        }
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "made-up"}):
            _, followed = fetch(pages, api)
            others = [fetch(pages, url)[1][0] for url in list(pages)[1:]]
        self.assertEqual(followed[0].get_header("Authorization"), "Bearer made-up")
        self.assertEqual(followed[1].full_url, "https://example.com/feed")
        for request in (followed[1], *others):
            self.assertIsNone(request.get_header("Authorization"))
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": ""}):
            self.assertIsNone(fetch(pages, api)[1][0].get_header("Authorization"))

    def test_a_failure_is_an_answer_and_never_an_exception(self):
        url = "https://example.com/feed"
        for failure, error in (
            ((404, {}, b"<h1>No</h1>"), "HTTP 404"),
            ((503, {}, b""), "HTTP 503"),
            (TimeoutError("timed out"), "timed out"),
            (urllib.error.URLError(TimeoutError()), "timed out"),
            (
                urllib.error.URLError(ConnectionRefusedError(111, "secret detail")),
                "could not connect (ConnectionRefusedError)",
            ),
            (
                http.HTTPException("secret detail"),
                "the answer broke off (HTTPException)",
            ),
        ):
            with self.subTest(error=error):
                fetched, _ = fetch({url: failure})
                self.assertEqual(fetched.error, error)
                self.assertFalse(fetched.ok)

    def test_a_status_is_reported_with_an_http_error(self):
        fetched, _ = fetch({"https://example.com/feed": (410, {}, b"")})
        self.assertEqual(fetched.status, 410)

    def test_the_user_agent_names_the_site_and_no_person(self):
        self.assertIn("https://security.libredevops.org", http.USER_AGENT)
        self.assertNotIn("@", http.USER_AGENT)


class Json(unittest.TestCase):
    def test_json_is_read_with_or_without_a_byte_order_mark(self):
        for body in (b'{"a": 1}', b'\xef\xbb\xbf{"a": 1}'):
            self.assertEqual(
                support.answer("https://example.com/x", body).json(), {"a": 1}
            )

    def test_anything_else_is_a_source_error(self):
        with self.assertRaisesRegex(model.SourceError, "not JSON"):
            support.answer("https://example.com/x", b"<html>").json()
        with self.assertRaisesRegex(model.SourceError, "HTTP 500"):
            http.Fetched("https://example.com/x", error="HTTP 500").json()

    def test_json_that_is_too_deep_to_read_is_a_source_error(self):
        deep = b'{"vulnerabilities":' + b"[" * 200_000
        with self.assertRaises(RecursionError):
            json.loads(deep)
        with self.assertRaisesRegex(model.SourceError, "not JSON"):
            support.answer("https://example.com/x", deep).json()


class OncePerRun(unittest.TestCase):
    def test_two_readers_of_one_address_share_a_download(self):
        ctx = support.make_ctx({model.KEV_URL: b"{}"})
        first, second = ctx.fetch(model.KEV_URL), ctx.fetch(model.KEV_URL)
        self.assertIs(first, second)
        self.assertEqual(ctx.asked, [model.KEV_URL])

    def test_a_failure_is_shared_too(self):
        ctx = support.make_ctx({})
        self.assertEqual(ctx.fetch("https://example.com/no").error, "HTTP 404")
        ctx.fetch("https://example.com/no")
        self.assertEqual(len(ctx.asked), 1)

    def test_threads_share_a_download_and_queue_for_a_host(self):
        busy = threading.Lock()
        asked = []

        def slow(url, **_options):
            self.assertTrue(
                busy.acquire(blocking=False), "two requests to one host at once"
            )
            time.sleep(0.005)
            asked.append(url)
            busy.release()
            return support.answer(url, b"{}")

        ctx = Context(support.NOW, fetcher=slow)
        urls = [f"https://example.com/{number % 4}" for number in range(16)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            answers = list(pool.map(ctx.fetch, urls))
        self.assertEqual(sorted(asked), sorted(set(urls)))
        self.assertEqual([answer.url for answer in answers], urls)


class Counting(unittest.TestCase):
    def test_a_drop_reason_the_report_does_not_know_is_refused(self):
        with self.assertRaises(ValueError):
            support.make_ctx({}).drop(support.make_source(), "typo")


if __name__ == "__main__":
    unittest.main()

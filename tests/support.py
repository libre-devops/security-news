"""
Shared by every test: puts scripts/ on the path, keeps the network shut, and runs a source on
feeds written here instead of downloaded.

    articles, result = support.read(source, support.fixture("rss.xml"))
    articles, result = support.read(source, {source.url: body, OTHER_URL: other_body})
"""

import contextlib
import io
import socket
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"

if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from newsfeed import model, pipeline  # noqa: E402
from newsfeed.context import Context  # noqa: E402
from newsfeed.http import Fetched  # noqa: E402

NOW = datetime(2026, 12, 25, 6, 0, tzinfo=UTC)


def _no_network(*_args, **_kwargs):
    raise AssertionError("a test tried to use the network")


socket.socket.connect = _no_network
socket.getaddrinfo = _no_network


def fixture(name):
    """A file from tests/fixtures, as bytes. Every one is written by hand, with made-up titles."""
    return (FIXTURES / name).read_bytes()


def answer(url, body, content_type="application/xml"):
    """What http.fetch returns for a good answer."""
    body = body.encode() if isinstance(body, str) else body
    return Fetched(url, url, 200, body, content_type)


def make_ctx(pages, *, now=NOW, previous=None):
    """
    A context whose downloads come from pages: an address to bytes, text or a Fetched. Any other
    address answers 404. ctx.asked lists the addresses a handler really asked for.
    """

    def fetcher(url, **_options):
        ctx.asked.append(url)
        page = pages.get(url)
        if page is None:
            return Fetched(url, status=404, error="HTTP 404")
        return page if isinstance(page, Fetched) else answer(url, page)

    ctx = Context(now, previous, fetcher)
    ctx.asked = []
    return ctx


def read(source, pages, *, now=NOW, previous=None):
    """
    Run one source the way the pipeline does and return the articles it keeps and its result.
    pages is the body of the source's own address, or a dict as make_ctx takes. Every article is
    checked with model.validate on the way.
    """
    pages = pages if isinstance(pages, dict) else {source.url: pages}
    ctx = make_ctx(pages, now=now, previous=previous)
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        articles = pipeline.run_source(source, ctx)
    result = ctx.results[source.id]
    if "the handler failed" in result.detail:
        raise AssertionError(printed.getvalue())
    for article in articles:
        wrong = model.validate(article)
        if wrong:
            raise AssertionError(f"{', '.join(wrong)} not valid: {article}")
    return articles, result


def make_source(**fields):
    """A source with nothing special about it, except what the test says."""
    return model.Source(
        **{
            "id": "example",
            "name": "Example feed",
            "url": "https://example.com/feed.xml",
            "vendor": "Example",
            "group": "Research blogs",
            "kind": "post",
            "home": "https://example.com/",
            "terms": "Made up for a test",
        }
        | fields
    )


def rss(*items, title="Example feed"):
    """An RSS 2.0 feed. Each item is (title, link, pubDate), then an optional description."""
    rows = "".join(
        f"<item><title>{item[0]}</title><link>{item[1]}</link>"
        + (f"<pubDate>{item[2]}</pubDate>" if item[2] else "")
        + (f"<description>{item[3]}</description>" if len(item) > 3 else "")
        + "</item>"
        for item in items
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
        f"<title>{title}</title><link>https://example.com/</link>{rows}</channel></rss>"
    ).encode()

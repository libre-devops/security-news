"""Reads RSS and Atom, and builds the article every source ends up as."""

import re
from calendar import timegm
from datetime import UTC, date, datetime, time
from email.utils import parsedate_to_datetime
from io import BytesIO
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import feedparser

from newsfeed.classify import GENERAL, classify_products, product_tag
from newsfeed.context import Context
from newsfeed.http import Fetched
from newsfeed.model import (
    MAX_CHILDREN,
    MAX_TITLE_LENGTH,
    Article,
    Source,
    SourceEmpty,
    SourceError,
)
from newsfeed.text import (
    clean_body,
    clean_html,
    extract_links,
    opening,
    strip_debris,
    truncate,
)

type Entry = Any  # a feedparser entry: a dict whose keys depend on the feed

# The text behind "Read more". A shorter one adds nothing to the summary already on the page.
MAX_BODY_LENGTH = 2500
MIN_BODY_LENGTH = 400

# A Tech Community feed carries whole posts, and a long post names half the product range in
# passing. What it is about is in its title and its opening.
MAX_CLASSIFIED_LENGTH = 1000

# A retired Tech Community board answers HTTP 200 with a channel of this name and no entries.
GONE_TITLE = "resource not found"

MAX_AUTHOR_LENGTH = 120

# feedparser looks for an e-mail address in an author, and its time grows with the square of the
# longest word: 80 KB with no space in it takes ten seconds. A research post can hold a long
# encoded string, so such a word is broken up and the feed is still read. The pattern starts only
# where a word does, so it reads a text once.
MAX_WORD_LENGTH = 2000
_LONG_WORD = re.compile(rb"(?<![\w.+-])[\w.+-]{%d,}" % (MAX_WORD_LENGTH + 1))

# feedparser gives up on a whole feed when one entry holds a reference to half a character.
_CHARACTER_REFERENCE = re.compile(rb"&#(?:[xX]([0-9a-fA-F]{1,6})|(\d{1,7}));")


def parse_when(value: str | None) -> datetime | date | None:
    """
    A date from a source's own text: a datetime in UTC, a plain date when it gives no time, or
    None. Reads ISO 8601 ("2026-12-18", "2026-12-18T09:30:00Z") and the form RSS uses.
    """
    text = (value or "").strip()
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            return date.fromisoformat(text)
        try:
            found = datetime.fromisoformat(text)
        except ValueError:
            found = parsedate_to_datetime(text)
        return found.replace(tzinfo=found.tzinfo or UTC).astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def entry_when(entry: Entry, name: str) -> datetime | date | None:
    """An entry's published or updated date, or None. Never a guess."""
    if (
        name not in entry
    ):  # feedparser answers "published" when asked for a missing "updated"
        return None
    raw = entry[name] or ""
    parsed = entry.get(f"{name}_parsed")
    if not parsed:
        return parse_when(raw)
    try:
        when = datetime.fromtimestamp(timegm(parsed), UTC)
    except (ValueError, OverflowError):
        return None
    # Midnight to the second is a post with a date and no time: feedparser reads "18 Dec 2026" that
    # way, and some blog software writes it so.
    return when if when.time() != time.min else when.date()


def entry_dates(entry: Entry) -> tuple[datetime | date | None, datetime | date | None]:
    """When an entry was published and, when the feed says so as well, last changed."""
    published, updated = entry_when(entry, "published"), entry_when(entry, "updated")
    return (published, updated) if published else (updated, None)


def entry_categories(entry: Entry) -> list[str]:
    """The categories a feed puts on an entry, as plain strings."""
    terms = ((tag.get("term") or "").strip() for tag in entry.get("tags") or [])
    return [term for term in terms if term]


def entry_body_html(entry: Entry) -> str:
    """
    The richest markup an entry offers: content:encoded when the feed fills it (the Microsoft
    blogs put the whole article there), otherwise the summary, which on Tech Community and CISA
    is already the entire post.
    """
    content = entry.get("content")
    if isinstance(content, list) and content and content[0].get("value"):
        html, base = content[0]["value"], content[0].get("base")
    else:
        html, base = entry.get("summary") or "", (
            entry.get("summary_detail") or {}
        ).get("base")
    if base:
        # feedparser has turned a post's own table of contents ("#timeline") into links to the
        # feed. Put back as they were, they are not taken for links to other pages.
        html = html.replace(f'href="{base}#', 'href="#')
    return str(html)


def passes_category_filter(source: Source, categories: list[str]) -> bool:
    """Whether an entry's own categories satisfy the source's filters."""
    has = {category.casefold() for category in categories}
    if any(category.casefold() in has for category in source.exclude_categories):
        return False
    include = source.include_categories
    return not include or any(category.casefold() in has for category in include)


def passes_title_filter(source: Source, title: str) -> bool:
    """Whether a title satisfies the source's drop_titles and keep_titles."""
    if any(re.search(pattern, title, re.IGNORECASE) for pattern in source.drop_titles):
        return False
    keep = source.keep_titles
    return not keep or any(re.search(pattern, title, re.IGNORECASE) for pattern in keep)


def _break_up(match: re.Match[bytes]) -> bytes:
    word = match[0]
    starts = range(0, len(word), MAX_WORD_LENGTH)
    return b" ".join(word[at : at + MAX_WORD_LENGTH] for at in starts)


def _drop_half_characters(match: re.Match[bytes]) -> bytes:
    code = int(match[1], 16) if match[1] else int(match[2])
    return b"" if 0xD800 <= code <= 0xDFFF else match[0]


def parse_feed(fetched: Fetched) -> Any:
    """
    Parse a download as RSS or Atom. Raises SourceError when it is neither, and SourceEmpty when
    it holds no entries.
    """
    if fetched.error:
        raise SourceError(fetched.error)
    if not fetched.body.strip():
        raise SourceError("the answer is empty")
    body = _LONG_WORD.sub(_break_up, fetched.body)
    body = _CHARACTER_REFERENCE.sub(_drop_half_characters, body)
    headers = {
        "content-type": fetched.content_type,
        "content-location": fetched.final_url,
    }
    # As a stream: feedparser takes a string or bytes for an address or a file name first.
    feed = feedparser.parse(BytesIO(body), response_headers=headers)
    if not feed.get("version"):
        raise SourceError("the answer is not a feed")
    if (feed.feed.get("title") or "").strip().casefold() == GONE_TITLE:
        raise SourceEmpty("the feed no longer exists (Resource Not Found)")
    if not feed.entries:
        raise SourceEmpty("the feed holds no entries")
    return feed


def _page_url(url: str, page: int) -> str:
    parts = urlsplit(url)
    query = [
        (key, value) for key, value in parse_qsl(parts.query, True) if key != "paged"
    ]
    return urlunsplit(parts._replace(query=urlencode([*query, ("paged", str(page))])))


def read_entries(source: Source, fetched: Fetched, ctx: Context) -> list[Entry]:
    """
    Every entry of a feed that passes the source's category and title filters, in feed order,
    with the later pages of a WordPress feed when source.pages asks for them. Counts what was
    read and what was filtered out. Raises SourceError or SourceEmpty when there is no feed.
    """
    entries = list(parse_feed(fetched).entries)
    for page in range(2, source.pages + 1):
        answer = ctx.fetch(_page_url(source.url, page))
        if answer.status == 404:
            break  # past the last page
        # Any other fault is the source's. Read as a short feed, it would take the older posts off
        # the page and bring them back as new.
        entries += parse_feed(answer).entries
    ctx.read(source, len(entries))

    kept = [
        entry
        for entry in entries
        if passes_category_filter(source, entry_categories(entry))
        and passes_title_filter(source, clean_html(entry.get("title")))
    ]
    ctx.drop(source, "filter", len(entries) - len(kept))
    return kept


def _stamp(when: datetime | date) -> str:
    """The form every date in feeds.json has: ISO 8601 in UTC, midnight for a plain date."""
    if not isinstance(when, datetime):
        return datetime(when.year, when.month, when.day, tzinfo=UTC).isoformat()
    return when.replace(tzinfo=when.tzinfo or UTC).astimezone(UTC).isoformat()


def _need_when(value: datetime | date | str) -> datetime | date:
    when = parse_when(value) if isinstance(value, str) else value
    if when is None:
        raise ValueError(f"not a date: {value!r}")
    return when


def build_article(
    source: Source,
    *,
    title: str,
    link: str,
    published: datetime | date | str,
    updated: datetime | date | str | None = None,
    text: str = "",
    summary: str | None = None,
    body_html: str = "",
    author: str = "",
    kind: str | None = None,
    category: str | None = None,
    product: str | None = None,
    fallback: str = GENERAL,
    children: list[dict[str, str]] | None = None,
    counts: dict[str, int] | None = None,
) -> Article:
    """
    One article, with every field the page expects.

    title, text, summary, body_html, author and the children's titles may hold markup: all of it
    is taken out here. A plain date, or an ISO string with no time, marks the article date_only.
    text is the source's description, however long: the summary is cut from its first sentences,
    unless summary gives our own words. body_html is stored only when the source has body=True. kind, category
    and product stand in for the source's own. With no product at all, the title and the start of
    the text are matched against the Microsoft product names, and fallback is the tag for an
    article that names none.
    """
    title = truncate(clean_html(title), MAX_TITLE_LENGTH)
    plain = strip_debris(clean_html(text))
    published = _need_when(published)
    author = truncate(clean_html(author), MAX_AUTHOR_LENGTH)
    if not author or "@" in author:  # AWS signs its bulletins with a mailbox
        author = source.default_author

    tag = product or source.product
    if tag:
        products = [product_tag(tag)]
    else:
        products = classify_products(title, plain[:MAX_CLASSIFIED_LENGTH], fallback)

    article: Article = {
        "title": title,
        "link": link.strip(),
        "published": _stamp(published),
        "kind": kind or source.kind,
        "summary": (
            truncate(opening(text) if summary is None else clean_html(summary))
            if source.excerpt
            else ""
        ),
        "author": author,
        "source": source.name,
        "source_id": source.id,
        "source_group": source.group,
        "source_kind": source.source_kind,
        "vendor": source.vendor,
        "source_category": category or source.category,
        "products": products,
        "tags": [product["name"] for product in products],
    }
    if source.board_id:
        article["board_id"] = source.board_id
    if not isinstance(published, datetime):
        article["date_only"] = True
    if updated is not None and _stamp(_need_when(updated)) > article["published"]:
        article["updated"] = _stamp(_need_when(updated))
    if children:
        article["children"] = [
            {**child, "title": truncate(clean_html(child["title"]), MAX_TITLE_LENGTH)}
            for child in children[:MAX_CHILDREN]
        ]
    if counts:
        article["counts"] = counts

    body = strip_debris(clean_body(body_html)) if body_html else ""
    if source.body and len(body) >= MIN_BODY_LENGTH:
        article["body"] = truncate(body, MAX_BODY_LENGTH)
        if links := extract_links(body_html):
            article["links"] = links

    # The whole text, for the CVE ids that sit beyond the cut. A key that starts with an
    # underscore is taken off before anything is written.
    article["_text"] = f"{plain} {body}".strip()
    return article


def entry_article(entry: Entry, source: Source, **changes: Any) -> Article | None:
    """
    One feed entry as an article, or None when it carries no date: count that with
    ctx.drop(source, "no_date"). changes are build_article arguments that replace what the entry
    says, such as published=, text= or kind=.
    """
    published, updated = entry_dates(entry)
    fields: dict[str, Any] = {
        "title": entry.get("title") or "",
        "link": entry.get("link") or "",
        "published": published,
        "updated": updated,
        "text": entry.get("summary") or "",
        "body_html": entry_body_html(entry),
        "author": entry.get("author") or "",
    } | changes
    if not fields["published"]:
        return None
    return build_article(source, **fields)


def default_handler(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """A plain feed: every entry that passes the filters and has a date."""
    articles = []
    for entry in read_entries(source, fetched, ctx):
        article = entry_article(entry, source)
        if article:
            articles.append(article)
        else:
            ctx.drop(source, "no_date")
    return articles

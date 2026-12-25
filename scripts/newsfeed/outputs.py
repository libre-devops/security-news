"""Writes what the site and its feed readers download."""

import gzip
import json
import re
from collections.abc import Iterator
from datetime import datetime
from email.utils import format_datetime
from html import escape
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import (  # nosec B405
    Element,
    SubElement,
    register_namespace,
    tostring,
)

from newsfeed.classify import PRODUCTS
from newsfeed.model import GROUPS, KINDS
from newsfeed.text import truncate

SITE_NAME = "Security News"
SITE_URL = "https://security.libredevops.org"
SITE_DESCRIPTION = (
    "Aggregated public security news, advisories, and threat intelligence"
)

SCHEMA = 2
MAX_RSS_ITEMS = 100
MAX_VIEW_ITEMS = 50

# Every visit downloads feeds.json, so it has a budget. It was 91,827 bytes on the wire before
# this pipeline. GitHub Pages compresses at level 5: the same file gives that same figure here.
MAX_WIRE_BYTES = 90_000
WIRE_LEVEL = 5
BODY_LENGTHS = range(2500, 499, -250)  # tried in turn until the file fits

# Some licences ask for a credit wherever the text goes, and the README has all of them.
RIGHTS = (
    "Each item belongs to its publisher. Terms and credits: "
    "https://github.com/libre-devops/security-news#credits"
)

REFRESH_MINUTES = 360  # how often a feed reader is asked to come back

# The products that get a feed: Microsoft's own. The other tags are vendors and topics, and a
# vendor has a feed of its own already.
FEED_PRODUCTS = (
    "defender-xdr",
    "sentinel",
    "entra",
    "defender-endpoint",
    "defender-identity",
    "defender-office",
    "defender-cloud-apps",
    "defender-cloud",
    "exposure-management",
    "security-copilot",
    "purview",
    "intune",
    "azure-network-security",
)

KEV_HOME = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
KEV_NAME = "CISA KEV catalogue"

ATOM = "http://www.w3.org/2005/Atom"
register_namespace("atom", ATOM)

# What XML 1.0 has no way to carry. One of these in one title makes the whole file unreadable.
_NOT_XML = re.compile(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _compact(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _spread(value: object) -> str:
    """JSON with each item of a list, and each key of an object that holds others, on a line."""
    if isinstance(value, list) and value:
        return "[\n" + ",\n".join(map(_compact, value)) + "\n]"
    if isinstance(value, dict) and any(
        isinstance(inside, (dict, list)) for inside in value.values()
    ):
        rows = (f"{_compact(key)}:{_spread(inside)}" for key, inside in value.items())
        return "{\n" + ",\n".join(rows) + "\n}"
    return _compact(value)


def feeds_json(payload: dict[str, Any]) -> str:
    """
    feeds.json as text: compact, with one article, one source and one CVE id to a line. The file
    is committed several times a day, and this way a commit holds only the lines that changed.
    """
    return _spread(payload) + "\n"


def _wire_bytes(text: str) -> int:
    return len(gzip.compress(text.encode("utf-8", errors="replace"), WIRE_LEVEL))


def fit(payload: dict[str, Any]) -> dict[str, Any]:
    """
    The payload with the stored texts cut as far as the budget needs. Message Center posts keep
    theirs: a reader with no admin access has nowhere else to read one.
    """
    length, size = 0, 0
    fitted = payload
    for length in BODY_LENGTHS:
        articles = [
            (
                article | {"body": truncate(article["body"], length)}
                if "body" in article and article.get("source_kind") != "graph"
                else article
            )
            for article in payload["articles"]
        ]
        fitted = payload | {"articles": articles}
        size = _wire_bytes(feeds_json(fitted))
        if size <= MAX_WIRE_BYTES:
            break
    over = "" if size <= MAX_WIRE_BYTES else f", over the budget of {MAX_WIRE_BYTES:,}"
    print(
        f"feeds.json: {size:,} bytes compressed{over}, texts cut at {length:,} characters"
    )
    return fitted


def _add(parent: Element, name: str, text: str, **attributes: str) -> None:
    """One element with text in it. The writer escapes the text."""
    element = SubElement(parent, name, attributes)
    element.text = _NOT_XML.sub("", text)


def _rss_date(iso: str) -> str:
    return format_datetime(datetime.fromisoformat(iso), usegmt=True)


def rss(
    items: list[dict[str, Any]], *, title: str, file: str, now: str, query: str = ""
) -> str:
    """
    An RSS 2.0 feed. An item is a title, link, description, published date, list of categories,
    and the name and home page of the source it came from.
    """
    root = Element("rss", version="2.0")
    channel = SubElement(root, "channel")
    _add(channel, "title", title)
    _add(channel, "link", f"{SITE_URL}/{query}")
    _add(channel, "description", SITE_DESCRIPTION)
    _add(channel, "language", "en-gb")
    _add(channel, "copyright", RIGHTS)
    _add(channel, "lastBuildDate", _rss_date(now))
    _add(channel, "ttl", str(REFRESH_MINUTES))
    SubElement(
        channel,
        f"{{{ATOM}}}link",
        href=f"{SITE_URL}/data/{file}",
        rel="self",
        type="application/rss+xml",
    )
    for given in items:
        item = SubElement(channel, "item")
        _add(item, "title", given["title"])
        _add(item, "link", given["link"])
        # Feed readers show a description as HTML, and this one is plain text. Without this an
        # advisory about "versions < 4.2" loses its end, and one that quotes markup runs it.
        _add(item, "description", escape(given["description"], quote=False))
        _add(item, "pubDate", _rss_date(given["published"]))
        _add(item, "guid", given["link"], isPermaLink="true")
        for category in dict.fromkeys(given["categories"]):
            _add(item, "category", category)
        _add(item, "source", given["source"], url=given["home"])
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        + tostring(root, encoding="unicode")
        + "\n"
    )


def _article_items(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """The articles as feed items, with their own fields left on for choosing between them."""
    homes = {row["id"]: row["home"] for row in payload["sources"]}
    return [
        article
        | {
            "description": article["summary"],
            "home": homes.get(article["source_id"], SITE_URL),
            "categories": [
                KINDS[article["kind"]],
                article["source_group"],
                *(product["name"] for product in article["products"]),
            ],
        }
        for article in payload["articles"]
    ]


def _long_date(iso: str) -> str:
    day = datetime.fromisoformat(iso)
    return f"{day.day} {day:%B %Y}"


def _kev_items(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """The newest KEV additions as feed items."""
    items = []
    for entry in payload["kev"].get("recent") or []:
        words = [f"Added to CISA's KEV catalogue on {_long_date(entry['added'])}."]
        if "due" in entry:
            words.append(f"CISA due date: {_long_date(entry['due'])}.")
        if entry["ransomware"]:
            words.append("Known use in ransomware campaigns.")
        items.append(
            {
                "title": " ".join(filter(None, (entry["id"], entry.get("name")))),
                "link": f"https://www.cve.org/CVERecord?id={entry['id']}",
                "description": " ".join(words),
                "published": f"{entry['added']}T00:00:00+00:00",
                "categories": [entry[k] for k in ("vendor", "product") if k in entry],
                "source": KEV_NAME,
                "home": KEV_HOME,
            }
        )
    return items


def _views(
    payload: dict[str, Any],
) -> Iterator[tuple[str, str, str, str, list[dict[str, Any]]]]:
    """
    Every view that can have a feed: its file name, title and type, the query that opens the same
    view on the page, and its items. The names come from the fixed lists above and in the model,
    never from a feed.
    """
    articles = _article_items(payload)
    for kind, label in KINDS.items():
        found = [a for a in articles if a["kind"] == kind]
        yield f"kind-{kind}", label, "kind", f"?kind={kind}", found
    for group in GROUPS:
        slug = group.lower().replace(" ", "-")
        found = [a for a in articles if a["source_group"] == group]
        yield f"from-{slug}", group, "group", f"?publisher={slug}", found
    for product in FEED_PRODUCTS:
        name = PRODUCTS[product]["name"]
        found = [a for a in articles if any(p["id"] == product for p in a["products"])]
        yield f"product-{product}", name, "product", f"?product={product}", found
    found = _kev_items(payload)
    yield "kev", "Known exploited vulnerabilities", "kev", "?kind=exploited", found


def view_feeds(payload: dict[str, Any]) -> dict[str, str]:
    """A feed for each view that holds something, and index.json, which lists them for the page."""
    files = {}
    index = []
    for name, title, view_type, query, found in _views(payload):
        items = found[:MAX_VIEW_ITEMS]
        if not items:
            continue
        file = f"{name}.xml"
        files[file] = rss(
            items,
            title=f"{SITE_NAME}: {title}",
            file=f"feeds/{file}",
            now=payload["lastUpdated"],
            query=query,
        )
        index.append(
            {"file": file, "title": title, "type": view_type, "items": len(items)}
        )
    return files | {"index.json": _spread(index) + "\n"}


def build_payload(
    articles: list[dict[str, Any]],
    source_rows: list[dict[str, Any]],
    blocks: dict[str, Any],
    now: str,
) -> dict[str, Any]:
    """The whole of feeds.json, in the order it is written."""
    return {
        "site": SITE_NAME,
        "schema": SCHEMA,
        "lastUpdated": now,
        "totalArticles": len(articles),
        "sources": source_rows,
        **blocks,
        "articles": articles,
    }


def write_text(path: Path, text: str) -> None:
    """Write a file whole or not at all: a run that dies half way must not publish half a feed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    # "replace", because half a character in one title must not cost the whole run.
    part.write_text(text, encoding="utf-8", errors="replace", newline="\n")
    part.replace(path)


def write_all(payload: dict[str, Any], out: Path) -> None:
    """Every data file the site serves, into the folder out."""
    payload = fit(payload)
    # Built before anything is written, so an error leaves the files as they were. feeds.json is
    # last, because the next run reads it as what this one published.
    views = view_feeds(payload)
    main = rss(
        _article_items(payload)[:MAX_RSS_ITEMS],
        title=SITE_NAME,
        file="feed.xml",
        now=payload["lastUpdated"],
    )
    files = {f"feeds/{name}": text for name, text in views.items()}
    files |= {"feed.xml": main, "feeds.json": feeds_json(payload)}
    for name, text in files.items():
        write_text(out / name, text)

    # A view that is empty now may have had a feed the last time this folder was written.
    for name, *_ in _views(payload):
        if f"{name}.xml" not in views:
            (out / "feeds" / f"{name}.xml").unlink(missing_ok=True)

"""
Independent research blogs, all kind "research". The page stores a title, a date, a link and the
opening of the feed's own description from each one, and never the post.

SpecterOps is not here on purpose: the terms of its website do not allow automated tools to read
it (https://specterops.io/terms-of-service/, read on 25 December 2026).
"""

import re
from typing import Any

from newsfeed.classify import add_product
from newsfeed.context import Context
from newsfeed.feeds import Entry, entry_article, read_entries
from newsfeed.http import Fetched
from newsfeed.model import Article, Source
from newsfeed.text import MAX_SUMMARY_LENGTH, opening, truncate

# Google puts the authors in the first paragraph of the post. A whole post can be megabytes, so
# only its start is searched.
_BYLINE = re.compile(
    r"<p\b[^>]*>(?:\s|<[^>]+>)*Written by:.*?</p\s*>", re.IGNORECASE | re.DOTALL
)
_BYLINE_WITHIN = 5000
# WordPress has already flattened the DFIR Report's first heading into the text.
_OPENING_LABEL = re.compile(r"^(?:Key Takeaways|Executive Summary)\b[\s:]*")

# A text that ends its last sentence, with or without a closing quote or bracket after it.
_ENDED = re.compile(r"[.!?\u2026][\"')\]\u2019\u201d]*$")

_HANDLE = re.compile(r"\s*\(@[^)]*\)")
# What a blog's software signs with when nobody has filled in a name. "Autor" is German.
_NOBODY = {"admin", "autor", "editor"}

# Medium adds this to every link in its feeds, to count where the reader came from.
_MEDIUM_TRACKING = re.compile(r"\?source=rss[^#]*")


def first_sentences(html: str) -> str:
    """The start of a description, with dots when it stops in the middle of a sentence."""
    start, rest = html[:_BYLINE_WITHIN], html[_BYLINE_WITHIN:]
    text = _OPENING_LABEL.sub("", opening(_BYLINE.sub(" ", start, count=1) + rest))
    if not text or len(text) > MAX_SUMMARY_LENGTH - 3 or _ENDED.search(text):
        return truncate(text)
    return text.rstrip(" ,;:-(") + "..."  # the feed made the cut, and lost the mark


def _byline(entry: Entry) -> str:
    # Without the handle: an author with an @ in it is taken for a mailbox further on.
    author = _HANDLE.sub("", (entry.get("author") or "")[:500]).strip()
    return "" if author.casefold() in _NOBODY else author


def research_posts(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """Every post that passes the filters, summed up by its own opening."""
    articles = []
    for entry in read_entries(source, fetched, ctx):
        description = entry.get("summary") or ""
        article = entry_article(
            entry,
            source,
            link=_MEDIUM_TRACKING.sub("", entry.get("link") or ""),
            text=description,
            summary=first_sentences(description),
            author=_byline(entry),
            fallback="threat-intelligence",
        )
        if article is None:
            ctx.drop(source, "no_date")
            continue
        if [tag["id"] for tag in article["products"]] == ["ai-security"]:
            # AI is a subject and no product, so a post about it is still threat research.
            add_product(article, "threat-intelligence")
        articles.append(article)
    return articles


def _blog(**fields: Any) -> Source:
    """A research blog. They publish a few times a month at most, so a post stays for 90 days."""
    rules = {
        "group": "Research blogs",
        "kind": "research",
        "window_days": 90,
        "max_entries": 5,
        "body": False,
        "handler": research_posts,
        "vendor": fields["name"],
    }
    return Source(**(rules | fields))


SOURCES: tuple[Source, ...] = (
    _blog(
        id="cisco_talos",
        name="Cisco Talos",
        url="https://blog.talosintelligence.com/rss/",
        max_entries=10,
        # The weekly newsletter and the staff interviews.
        exclude_categories=("Threat Source newsletter", "Humans of Talos"),
        home="https://blog.talosintelligence.com/",
        # No terms are given for the feed.
        terms="Copyright Cisco",
        terms_url="https://blog.talosintelligence.com/",
    ),
    _blog(
        id="unit42",
        excerpt=False,
        name="Unit 42",
        url="https://unit42.paloaltonetworks.com/feed/",
        include_categories=("Threat Research",),
        home="https://unit42.paloaltonetworks.com/",
        # Personal use and no republishing, and feeds are not mentioned: so a title and a link only.
        terms="Palo Alto Networks terms of use",
        terms_url="https://www.paloaltonetworks.com/legal-notices/terms-of-use",
    ),
    _blog(
        id="google_threat_intel",
        name="Google Threat Intelligence",
        # The address the blog links as its RSS feed. Each description is a whole post.
        url="https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v",
        home="https://cloud.google.com/blog/topics/threat-intelligence",
        # They allow automated reading as far as robots.txt does.
        terms="Google terms of service",
        terms_url="https://policies.google.com/terms",
    ),
    _blog(
        id="dfir_report",
        name="The DFIR Report",
        url="https://thedfirreport.com/feed/",
        home="https://thedfirreport.com/",
        # No terms are given for the feed.
        terms="Copyright The DFIR Report",
        terms_url="https://thedfirreport.com/",
    ),
    _blog(
        id="volexity",
        name="Volexity",
        url="https://www.volexity.com/feed/",
        home="https://www.volexity.com/blog/",
        # No terms are given for the feed.
        terms="Copyright Volexity",
        terms_url="https://www.volexity.com/",
    ),
    _blog(
        id="watchtowr_labs",
        name="watchTowr Labs",
        url="https://labs.watchtowr.com/rss/",
        home="https://labs.watchtowr.com/",
        # robots.txt invites automated reading, and to be cited.
        terms="Copyright watchTowr",
        terms_url="https://labs.watchtowr.com/robots.txt",
    ),
    _blog(
        id="dirkjanm",
        name="dirkjanm.io",
        url="https://dirkjanm.io/feed.xml",
        default_author="Dirk-jan Mollema",
        home="https://dirkjanm.io/",
        terms="CC BY 4.0",
        terms_url="https://creativecommons.org/licenses/by/4.0/",
    ),
    _blog(
        id="cloudbrothers",
        excerpt=False,
        name="Cloudbrothers",
        url="https://cloudbrothers.info/en/index.xml",  # the other one links the German pages
        default_author="Fabian Bader",
        home="https://cloudbrothers.info/en/",
        # Copies for private use only, and feeds are not mentioned: so a title and a link only.
        terms="Copyright Fabian Bader",
        terms_url="https://cloudbrothers.info/en/impressum/",
    ),
    _blog(
        id="doublepulsar",
        name="DoublePulsar",
        # Published on Medium, which gives the whole post as the description.
        url="https://doublepulsar.com/feed",
        default_author="Kevin Beaumont",
        home="https://doublepulsar.com/",
        # robots.txt leaves the feed open. It also names Medium's licence, which answers HTTP 403 to
        # anything but a browser, so its terms are not known here.
        terms="Copyright Kevin Beaumont",
        terms_url="https://doublepulsar.com/",
    ),
)

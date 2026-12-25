"""What a source is, what a run records about it, and what a finished article looks like."""

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from newsfeed.classify import PRODUCTS
from newsfeed.text import MAX_LINK_LENGTH, MAX_SUMMARY_LENGTH

# Read by the CISA source, the MSRC source and the enrichment, so they are named once here.
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# CISA's own copy on GitHub, for a day when cisa.gov does not answer.
KEV_MIRROR_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
    "known_exploited_vulnerabilities.json"
)
KEV_URLS = (KEV_URL, KEV_MIRROR_URL)
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

# The kind of news, and the label the page gives it.
KINDS = {
    "advisory": "Advisories",
    "research": "Threat research",
    "detection": "Detections",
    "change": "Product changes",
    "post": "Posts",
}

GROUPS = (
    "Microsoft",
    "Splunk",
    "AWS",
    "Google Cloud",
    "HashiCorp",
    "CISA",
    "NCSC",
    "Research blogs",
)

# Nothing older than this is kept, whatever window its source asks for.
HARD_CUT_DAYS = 120
MAX_TITLE_LENGTH = 300
MAX_CHILDREN = 40
MAX_CVES = 40

type Article = dict[str, Any]

# handler(source, fetched, ctx): the Source, the http.Fetched answer from its address and the
# context.Context of the run. It returns every article the source holds. The pipeline applies the
# window and the cap, and counts what they drop.
type Handler = Callable[..., list[Article]]


@dataclass(frozen=True, kw_only=True)
class Source:
    """One feed, page or data file, and the rules for what is kept from it."""

    id: str  # stable, snake case; never reused for a different feed
    name: str  # what the reader sees
    url: str
    vendor: str  # who published it
    group: str  # the filter it sits under, one of GROUPS
    kind: str  # one of KINDS
    home: str  # a page a reader can open, never an API address
    terms: str  # the name of the licence or terms. It is on the page: notes go in a comment
    terms_url: str = ""
    mirrors: tuple[str, ...] = ()  # the same file elsewhere, for when url fails
    product: str | None = None  # the tag every item gets; None classifies by text
    window_days: int = 30
    max_entries: int = 25  # newest first, after the filters and the window
    pages: int = 1  # WordPress feeds: how many ?paged= pages to read
    # Matched without regard to case against an entry's own categories. An entry needs one of the
    # included ones, when any are listed, and none of the excluded ones.
    include_categories: tuple[str, ...] = ()
    exclude_categories: tuple[str, ...] = ()
    # Regular expressions, also without regard to case. A title needs one of keep_titles, when any
    # are listed, and none of drop_titles.
    drop_titles: tuple[str, ...] = ()
    keep_titles: tuple[str, ...] = ()
    body: bool = False  # True only where the licence lets the page store the text
    excerpt: bool = (
        True  # False where the terms let nothing be copied: a title and a link only
    )
    handler: Handler | None = None  # None reads it as an RSS or Atom feed

    # Fields the page has always been given.
    category: str = ""  # source_category; the kind's label when empty
    default_author: str = ""  # for an entry that names nobody; the vendor when empty
    # What the address answers with: "rss", "json", "page" and so on. With "graph" nothing is
    # downloaded first, because the handler makes its own signed-in request.
    source_kind: str = "rss"
    board_id: str | None = None

    def __post_init__(self) -> None:
        if not self.category:
            object.__setattr__(self, "category", KINDS.get(self.kind, ""))
        if not self.default_author:
            object.__setattr__(self, "default_author", self.vendor)


class SourceProblem(Exception):
    """Raised by a handler when its source gave nothing it can use. The text goes on the page."""

    status = "error"


class SourceError(SourceProblem):
    """The source answered with an error, or with something that is not what it should be."""


class SourceEmpty(SourceProblem):
    """The source answered properly and holds nothing. A fault to look into."""

    status = "empty"


class SourceSkipped(SourceProblem):
    """The source was not read, on purpose."""

    status = "skipped"


@dataclass
class SourceResult:
    """What happened to one source in this run."""

    status: str = "ok"
    detail: str = ""  # why, in a few words, when the status is not ok
    http_status: int | None = None
    read: int = 0
    kept: int = 0
    dropped: Counter[str] = field(
        default_factory=Counter
    )  # by reason, see DROP_REASONS
    newest: str = (
        ""  # date of the newest item the source gave, inside its window or not
    )
    seconds: float = 0.0


DROP_REASONS = ("filter", "window", "no_date", "duplicate", "invalid", "cap")


def is_https(url: object) -> bool:
    """Whether this is a full https address: the only kind this pipeline follows or publishes."""
    if not isinstance(url, str) or len(url) > MAX_LINK_LENGTH or re.search(r"\s", url):
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme == "https" and bool(parts.hostname)


def _is_time(value: str) -> bool:
    # Dates are compared and sorted as text, so every one of them is in UTC.
    try:
        return datetime.fromisoformat(value).utcoffset() == timedelta(0)
    except ValueError:
        return False


def _child_is_good(child: object) -> bool:
    return (
        isinstance(child, dict)
        and isinstance(child.get("title"), str)
        and bool(child["title"])
        and is_https(child.get("link"))
        and ("ref" not in child or is_https(child["ref"]))
        and not set(child) - {"title", "link", "ref"}
    )


# field -> (what a good value is, whether an article must have the field)
_CHECKS: dict[str, tuple[Callable[[Any], bool], bool]] = {
    "title": (lambda v: isinstance(v, str) and 0 < len(v) <= MAX_TITLE_LENGTH, True),
    "link": (is_https, True),
    "published": (_is_time, True),
    "summary": (lambda v: isinstance(v, str) and len(v) <= MAX_SUMMARY_LENGTH, True),
    "kind": (lambda v: v in KINDS, True),
    "source": (lambda v: isinstance(v, str) and bool(v), True),
    "source_id": (lambda v: isinstance(v, str) and bool(v), True),
    "source_group": (lambda v: v in GROUPS, True),
    "vendor": (lambda v: isinstance(v, str) and bool(v), True),
    "products": (
        lambda v: isinstance(v, list)
        and bool(v)
        and all(p.get("id") in PRODUCTS for p in v),
        True,
    ),
    "date_only": (lambda v: v is True, False),
    "updated": (_is_time, False),
    "first_seen": (_is_time, False),
    "cves": (
        lambda v: isinstance(v, list)
        and 0 < len(v) <= MAX_CVES
        and v == sorted(set(v))
        and all(re.fullmatch(r"CVE-\d{4}-\d{4,19}", i) for i in v),
        False,
    ),
    "children": (
        lambda v: isinstance(v, list)
        and 0 < len(v) <= MAX_CHILDREN
        and all(map(_child_is_good, v)),
        False,
    ),
    "counts": (
        lambda v: isinstance(v, dict)
        and bool(v)
        and all(type(n) is int for n in v.values()),
        False,
    ),
    "body": (lambda v: isinstance(v, str) and bool(v), False),
    "links": (
        lambda v: isinstance(v, list)
        and all(
            re.match(r"https?://", i.get("url", ""), re.IGNORECASE)
            and len(i["url"]) <= MAX_LINK_LENGTH
            for i in v
        ),
        False,
    ),
}


def _passes(is_good: Callable[[Any], bool], value: object) -> bool:
    try:
        return bool(is_good(value))
    except (AttributeError, TypeError):
        return False  # a list where a string should be, and the like


def validate(article: Article) -> list[str]:
    """The names of the fields that are missing or wrong. An empty list is a good article."""
    return [
        name
        for name, (is_good, required) in _CHECKS.items()
        if (name in article and not _passes(is_good, article[name]))
        or (name not in article and required)
    ]

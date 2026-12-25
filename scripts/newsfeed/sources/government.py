"""Advisories and guidance from CISA and the NCSC, and the days CISA adds to its KEV catalogue."""

import re
from collections import defaultdict
from datetime import date, datetime
from typing import Any
from urllib.parse import urlsplit

from newsfeed.context import Context
from newsfeed.feeds import (
    Entry,
    build_article,
    entry_article,
    entry_when,
    parse_when,
    read_entries,
)
from newsfeed.http import Fetched
from newsfeed.model import (
    KEV_MIRROR_URL,
    KEV_URL,
    Article,
    Source,
    SourceEmpty,
    SourceError,
)
from newsfeed.text import clean_html, cve_ids, truncate

KEV_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

CISA_ADVISORIES_URL = (
    "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml"
)

MAX_NAMED_PRODUCTS = 3
MAX_PRODUCT_LENGTH = 60

# A product the catalogue names with a word that says nothing until its vendor is in front of it.
_NEEDS_VENDOR = re.compile(
    r"multiple\b.*|(?:backup|cli|client|controllers?|core|director|docs|enterprise|forms"
    r"|framework|kernel|platform|portal(?: and .*)?|project|routers?|runtime|server"
    r"|service provider console|viewer|webmail|workspace)",
    re.IGNORECASE,
)

# Where a CISA text starts to say what it is about. Above it stand update notices and a table
# that repeats the title.
_CISA_OPENING = re.compile(
    r">\s*(?:Executive Summary|Purpose)(?:\s|&nbsp;)*(?=</)", re.IGNORECASE
)
_WRITTEN_DATE = r"([A-Z][a-z]+ \d{1,2}, \d{4})"
_ORIGINAL_DATE = re.compile(rf"\bOriginal Publication:?\s+{_WRITTEN_DATE}")
_UPDATE_DATE = re.compile(rf"\b(?:Last )?Update:?\s+{_WRITTEN_DATE}")

# The first part of an NCSC address, and the one name this page gives it.
_NCSC_CATEGORIES = {
    "blogs": "Blogs",
    "guidance": "Guidance",
    "news": "News",
    "report": "Reports",
}


def _long_date(day: date) -> str:
    return f"{day.day} {day:%B %Y}"


def _product_name(entry: dict[str, Any]) -> str:
    """What a reader would call the product: "Movable Type", but "Drupal Core"."""
    vendor = clean_html(str(entry.get("vendorProject") or ""))
    product = clean_html(str(entry.get("product") or "")) or vendor
    if product.casefold() == "multiple products":
        product = f"{vendor} products".strip()
    elif _NEEDS_VENDOR.fullmatch(product) and vendor and vendor not in product:
        product = f"{vendor} {product}"
    return truncate(product, MAX_PRODUCT_LENGTH)


def _product_names(entries: list[dict[str, Any]]) -> list[str]:
    """
    Every product once, in order. A name that another one already holds is left out: CISA has both
    "MiCollab" and "MiCollab and MiVoice", and next to each other they read as a mistake.
    """
    names = list(dict.fromkeys(filter(None, map(_product_name, entries))))
    held = {
        part
        for name in names
        if " and " in name
        for part in re.split(r", | and ", name)
    }
    return [name for name in names if name not in held]


def _uses_ransomware(entry: dict[str, Any]) -> bool:
    return entry.get("knownRansomwareCampaignUse") == "Known"


def _kev_summary(entries: list[dict[str, Any]]) -> str:
    """How many, how soon, and whether ransomware groups use any of them."""
    noun = "vulnerability" if len(entries) == 1 else "vulnerabilities"
    parts = [f"{len(entries)} {noun} added to the KEV catalogue."]
    due = [parse_when(str(entry.get("dueDate") or "")) for entry in entries]
    if days := [day for day in due if day]:
        earliest = "Due" if len(entries) == 1 else "Earliest due"
        parts.append(
            f"{earliest} date for US federal agencies: {_long_date(min(days))}."
        )
    known = [entry["cveID"] for entry in entries if _uses_ransomware(entry)]
    if not known:
        # CISA records "Unknown", which is not the same as "no".
        parts.append("No ransomware use is known.")
    elif len(known) <= 3:
        parts.append(f"Ransomware use is known for {' and '.join(known)}.")
    else:
        parts.append(f"Ransomware use is known for {len(known)} of them.")
    return " ".join(parts)


def _kev_day(source: Source, day: date, entries: list[dict[str, Any]]) -> Article:
    """One item for everything CISA added on one day."""
    # The title has room for three names, so the ones used by ransomware groups come first, then
    # Microsoft's, which most readers of this page run.
    entries = sorted(
        entries,
        key=lambda entry: (
            not _uses_ransomware(entry),
            entry.get("vendorProject") != "Microsoft",
        ),
    )
    products = _product_names(entries)
    named = ", ".join(products[:MAX_NAMED_PRODUCTS])
    if len(products) > MAX_NAMED_PRODUCTS:
        # With a comma, because a name can hold an "and" of its own.
        named += f", and {len(products) - MAX_NAMED_PRODUCTS} more"
    noun = "vulnerability" if len(entries) == 1 else "vulnerabilities"
    title = f"CISA adds {len(entries)} exploited {noun}"
    return build_article(
        source,
        title=f"{title}: {named}" if named else title,
        link=f"{KEV_PAGE}#{day.isoformat()}",
        published=day,
        summary=_kev_summary(entries),
        children=[
            {
                "title": f"{entry['cveID']} {entry.get('vulnerabilityName') or ''}",
                "link": f"https://www.cve.org/CVERecord?id={entry['cveID']}",
            }
            for entry in entries
        ],
    )


def cisa_kev(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """The KEV catalogue as news: one item for each day on which CISA added to it."""
    catalogue = fetched.json()
    listed = catalogue.get("vulnerabilities") if isinstance(catalogue, dict) else None
    if not isinstance(listed, list):
        raise SourceError("the answer is not the KEV catalogue")
    if not listed:
        raise SourceEmpty("the KEV catalogue holds no entries")

    days: defaultdict[date, list[dict[str, Any]]] = defaultdict(list)
    undated = 0
    for entry in listed:
        if not isinstance(entry, dict) or cve_ids(str(entry.get("cveID"))) != [
            entry.get("cveID")
        ]:
            ctx.drop(source, "invalid")
            continue
        day = parse_when(str(entry.get("dateAdded") or ""))
        if day is None:
            undated += 1
        else:
            days[day.date() if isinstance(day, datetime) else day].append(entry)
    ctx.drop(source, "no_date", undated)
    # Counted in days, as the items are: the rest of the row counts items too.
    ctx.read(source, len(days) + undated + ctx.results[source.id].dropped["invalid"])
    return [_kev_day(source, day, entries) for day, entries in days.items()]


def _written_day(text: str) -> date | None:
    """A date as CISA writes it in a text: October 20, 2026."""
    try:
        return datetime.strptime(text, "%B %d, %Y").date()
    except ValueError:
        return None


def _entry_day(entry: Entry) -> datetime | date | None:
    """
    An entry's date. These feeds stamp every item 12:00:00, which is their way of leaving the time
    out, and shown as a time it would be wrong.
    """
    when = entry_when(entry, "published")
    if isinstance(when, datetime) and f"{when:%H:%M:%S}" == "12:00:00":
        return when.date()
    return when


def _cisa_article(source: Source, entry: Entry) -> Article | None:
    """One alert or advisory, from where its text starts to say what it is about."""
    html = entry.get("summary") or ""
    start = _CISA_OPENING.search(html)
    opening = html[start.end() :] if start else html

    # What stands above the text also carries the right dates: an advisory's date in the feed is
    # the day its page was drafted, up to five days before it came out.
    above = clean_html(html[: start.start()] if start else "")
    original = _ORIGINAL_DATE.search(above)
    published = (original and _written_day(original[1])) or _entry_day(entry)
    updates = [_written_day(found) for found in _UPDATE_DATE.findall(above)]
    return entry_article(
        entry,
        source,
        published=published,
        updated=max((day for day in updates if day), default=None),
        summary=opening,
        body_html=opening,
    )


def cisa_security(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """CISA's alerts and its cybersecurity advisories, which are two feeds."""
    entries = read_entries(source, fetched, ctx)
    entries += read_entries(source, ctx.fetch(CISA_ADVISORIES_URL), ctx)
    articles = []
    for entry in entries:
        if "/ics-" in (entry.get("link") or ""):
            # Industrial control systems have feeds of their own. None is in these two today.
            ctx.drop(source, "filter")
            continue
        article = _cisa_article(source, entry)
        if article:
            articles.append(article)
        else:
            ctx.drop(source, "no_date")
    return articles


def ncsc_security(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """
    Everything the NCSC publishes, sorted by the part of its site it is on. Its alerts are among
    its news, and the ones that name a CVE are advisories like CISA's on the same flaw.
    """
    articles = []
    for entry in read_entries(source, fetched, ctx):
        part = urlsplit(entry.get("link") or "").path.strip("/").split("/")[0]
        alert = part == "news" and cve_ids(
            entry.get("title") or "", entry.get("summary") or ""
        )
        article = entry_article(
            entry,
            source,
            published=_entry_day(entry),
            updated=None,
            kind="advisory" if part == "report" or alert else "post",
            category=_NCSC_CATEGORIES.get(part),
        )
        if article:
            articles.append(article)
        else:
            ctx.drop(source, "no_date")
    return articles


SOURCES = (
    Source(
        id="cisa_kev",
        name="CISA KEV catalogue",
        url=KEV_URL,
        vendor="CISA",
        group="CISA",
        kind="advisory",
        product="cisa-advisories",
        max_entries=30,
        handler=cisa_kev,
        mirrors=(KEV_MIRROR_URL,),
        source_kind="json",
        home=KEV_PAGE,
        terms="CC0 1.0",
        terms_url="https://www.cisa.gov/sites/default/files/licenses/kev/license.txt",
    ),
    Source(
        id="cisa_security",
        name="CISA Cybersecurity Advisories",
        url="https://www.cisa.gov/cybersecurity-advisories/alerts.xml",
        vendor="CISA",
        group="CISA",
        kind="advisory",
        product="cisa-advisories",
        max_entries=20,
        # The catalogue itself says more than these notices do.
        drop_titles=(r"^CISA Adds .* Known Exploited",),
        body=True,
        handler=cisa_security,
        home="https://www.cisa.gov/news-events/cybersecurity-advisories",
        terms="TLP:CLEAR, subject to copyright",
        terms_url="https://www.cisa.gov/notification",
    ),
    Source(
        id="ncsc_security",
        name="NCSC Security Feed",
        url="https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
        vendor="NCSC",
        group="NCSC",
        kind="post",
        product="ncsc-guidance",
        max_entries=15,
        body=True,
        handler=ncsc_security,
        home="https://www.ncsc.gov.uk/",
        terms="Open Government Licence v3.0",
        terms_url="https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/",
    ),
)

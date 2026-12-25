"""What Splunk publishes for the people who run it, and the Splunk Enterprise release dates."""

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any

from newsfeed.context import Context
from newsfeed.feeds import (
    Entry,
    build_article,
    entry_article,
    entry_dates,
    parse_when,
    passes_title_filter,
    read_entries,
)
from newsfeed.http import Fetched
from newsfeed.model import Article, Source, SourceEmpty, SourceError, is_https
from newsfeed.text import clean_html


def _long_date(day: date) -> str:
    return f"{day.day} {day:%B %Y}"


def _listed(names: Iterable[str]) -> str:
    *most, last = names
    return f"{', '.join(most)} and {last}" if most else last


def _count(number: int, one: str, many: str) -> str:
    return f"{number} {one if number == 1 else many}"


_VERSION = re.compile(r"\d+(?:\.\d+)+")


def _in_order(version: str) -> tuple[int, ...]:
    return tuple(map(int, version.split(".")))


# Advisories. Splunk publishes most of a month's advisories on one day, so a day is one item.

_OWN_FLAWS = re.compile(r"\bSecurity (?:Vulnerabilit|Hardening)", re.IGNORECASE)
_PACKAGE_UPDATE = re.compile(r"\bThird-Party Package Update", re.IGNORECASE)
# "Vulnerability in Java (CVE-2026-1) on Splunk Products - November 2026" is about Java.
_ADVISORY_SUBJECT = re.compile(
    r"\b(?:Vulnerabilit(?:y|ies)|Hardening|Updates?) in (.+?)"
    r"(?= \(| on Splunk | affecting | - |$)",
    re.IGNORECASE,
)
# "... in Splunk Enterprise versions 10.4.4, 10.2.8, and 9.4.16 or higher": where a flaw is fixed.
# "Versions below 1.2.1" says the same of 1.2.1.
_FIXED_IN = re.compile(
    r"\b[Ii]n Splunk ([^.]{1,60}?) versions? (?:below )?"
    r"(\d+(?:\.\d+)+(?:(?:, and |, | and )\d+(?:\.\d+)+)*)(?=[ .,])"
)


def _batch_link(source: Source, day: date) -> str:
    return f"{source.home}#{day.isoformat()}"


def _advisory_order(row: tuple[str, str]) -> tuple[int, str]:
    # Splunk's own flaws, then other people's flaws in Splunk products, then package updates.
    # The titles start with the advisory number, so each part is in Splunk's order.
    title = row[1]
    if _PACKAGE_UPDATE.search(title):
        return 2, title
    return (0 if _OWN_FLAWS.search(title) else 1), title


def _fixed_versions(texts: Iterable[str]) -> dict[str, tuple[str, ...]]:
    """
    The versions to update to, by product, newest first. Two advisories of a day can name one
    release line at different versions, and the later of them has both fixes.
    """
    lines: dict[str, dict[tuple[int, ...], str]] = defaultdict(dict)
    for text in texts:
        for product, versions in _FIXED_IN.findall(clean_html(text)):
            for version in _VERSION.findall(versions):
                line = _in_order(version)[:2]
                known = lines[product].get(line, version)
                lines[product][line] = max(known, version, key=_in_order)
    return {
        product: tuple(sorted(found.values(), key=_in_order, reverse=True))
        for product, found in lines.items()
    }


def _products_line(rows: list[tuple[str, str]]) -> str:
    """
    What a day's advisories are about: the versions to update to where they say, then the
    products they only name. rows is title and text.
    """
    fixed = _fixed_versions(text for _, text in rows)
    together: dict[tuple[str, ...], list[str]] = defaultdict(list)
    for product, versions in fixed.items():
        together[versions].append(product)
    updates = "; ".join(
        f"{_listed(products)} {_listed(versions)}"
        for versions, products in together.items()
    )

    # A title can also be about somebody else's software, such as Java.
    subjects = [_ADVISORY_SUBJECT.search(title) for title, _ in rows]
    named = dict.fromkeys(
        found[1].removeprefix("Splunk ")
        for found in subjects
        if found and found[1].startswith("Splunk ")
    )
    others = [name for name in named if name not in fixed]

    # Every name has lost its "Splunk ", which is said once in front of them all.
    line = f" Updated versions: Splunk {updates}." if updates else ""
    if others:
        line += f" {'Also covers' if updates else 'Covers'} Splunk {_listed(others)}."
    return line


def _batch(
    source: Source, day: date, advisories: dict[str, tuple[str, str]], before: Article
) -> Article:
    """
    One day's advisories as one item. advisories is link to title and text, and before is the
    item the last file had for the day.
    """
    rows = sorted(
        ((link, title) for link, (title, _) in advisories.items()), key=_advisory_order
    )
    updates = [title for _, title in rows if _PACKAGE_UPDATE.search(title)]
    others = [title for _, title in rows if not _PACKAGE_UPDATE.search(title)]

    parts = []
    if others:
        products = "for Splunk products"
        parts.append(
            _count(len(others), f"advisory {products}", f"advisories {products}")
        )
    if updates:
        update = "third-party package update"
        parts.append(_count(len(updates), update, f"{update}s"))
    summary = f"{', '.join(parts)}."
    summary += _products_line([advisories[link] for link, _ in rows])
    same = {child["link"] for child in before.get("children") or []} == set(advisories)
    if same and not all(text for _, text in advisories.values()):
        # Part of the day has left the feed, and its texts with it. They named the versions.
        summary = before.get("summary") or summary

    return build_article(
        source,
        title=f"Splunk security advisories: {len(rows)} published on {_long_date(day)}",
        link=_batch_link(source, day),
        published=day,
        summary=summary,
        children=[{"title": title, "link": link} for link, title in rows],
    )


def splunk_advisories(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """One item for each day with several advisories, a plain item for a day with one."""
    days: dict[date, dict[str, tuple[str, str]]] = defaultdict(dict)
    for entry in read_entries(source, fetched, ctx):
        published = entry_dates(entry)[0]
        title = clean_html(entry.get("title"))
        link = (entry.get("link") or "").strip()
        if published is None:
            ctx.drop(source, "no_date")
        elif not title or not is_https(link):
            ctx.drop(source, "invalid")
        else:
            # The feed writes every date as midnight, which is no time at all.
            day = published.date() if isinstance(published, datetime) else published
            days[day][link] = (title, entry.get("summary") or "")

    # The feed holds the newest 30 advisories, so new ones push a batch off its end a few at a
    # time. The last file still has the whole of it.
    oldest = min(days, default=None)
    for before in ctx.previous_by_source.get(source.id, []):
        day = datetime.fromisoformat(before["published"]).date()
        if oldest is None or day > oldest:
            continue
        for row in before.get("children") or [before]:
            if passes_title_filter(source, row["title"]):
                kept = (row["title"], row.get("summary") or "")
                days[day].setdefault(row["link"], kept)

    articles = []
    for day, rows in days.items():
        if len(rows) > 1:
            before = ctx.previous_by_link.get(_batch_link(source, day), {})
            articles.append(_batch(source, day, rows, before))
            continue
        for link, (title, text) in rows.items():
            articles.append(
                build_article(source, title=title, link=link, published=day, text=text)
            )
    return articles


# Analytic stories. A description opens with the story's record, on one line:
# "Created: 2026-12-10 Last Updated: 2026-12-11 ID: ... Author: ... Product: ... Description ..."

_STORY_TITLE = re.compile(r"^Analytics? Story:\s*", re.IGNORECASE)
_STORY_CREATED = re.compile(r"\s*Created:\s*(\d{4}-\d{2}-\d{2})\b")
_STORY_UPDATED = re.compile(r"\bLast Updated:\s*(\d{4}-\d{2}-\d{2})\b")
_STORY_AUTHOR = re.compile(r"\bAuthor:\s*(.+?)\s+Product:", re.DOTALL)
_STORY_TEXT = re.compile(r"\bDescription\s+(.+)", re.DOTALL)
_STORY_WHY = re.compile(r"\s*\n\s*Why it matters\s+")


def _story(source: Source, entry: Entry) -> Article | None:
    record = entry.get("summary") or ""
    # pubDate is the day of the last edit, and old stories are edited by the dozen.
    created = _STORY_CREATED.match(record)
    day = parse_when(created[1]) if created else None
    if day is None:
        return None
    author, text = _STORY_AUTHOR.search(record), _STORY_TEXT.search(record)
    updated = _STORY_UPDATED.search(record)

    # "Why it matters" is a heading that the feed ran into the sentence after it.
    about, *why = _STORY_WHY.split(text[1] if text else "", maxsplit=1)
    lines = about.split("\n")
    if why:
        lines += ["Why it matters", *why[0].split("\n")]
    return entry_article(
        entry,
        source,
        title=_STORY_TITLE.sub("", clean_html(entry.get("title"))),
        published=day,
        updated=parse_when(updated[1]) if updated else None,
        text=about,
        body_html="".join(f"<p>{line}</p>" for line in lines),
        author=author[1] if author else "",
    )


def splunk_stories(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """Every analytic story, dated by the day it was written."""
    articles = []
    for entry in read_entries(source, fetched, ctx):
        article = _story(source, entry)
        if article:
            articles.append(article)
        else:
            ctx.drop(source, "no_date")  # the feed also lists its category pages
    return articles


# Content releases, from GitHub's API. Its Atom feed has the same notes, and GitHub's robots.txt
# asks automated readers to stay off that address. The notes are Markdown, with a number in the
# heading over each list of names.

_RELEASE_COUNTS = (
    ("new_stories", "New Analytic Stor(?:y|ies)", "new analytic story", "stories"),
    ("new_analytics", "New Analytics?", "new analytic", "analytics"),
    ("updated_analytics", "Updated Analytics?", "updated analytic", "analytics"),
)
_NEW_STORIES = re.compile(r"\bNew Analytic Stor(?:y|ies)\b", re.IGNORECASE)
_LIST_ITEM = re.compile(r"[-*]\s+(\S.*)")
_LINKED = re.compile(r"\[(.+)\]\(\S+\)")
STORIES_HOME = "https://research.splunk.com/stories/"


def _story_link(name: str) -> str:
    # The link in the notes answers 404 for a name with a hyphen in it. This is how the site
    # itself forms the address.
    slug = re.sub(r"[^\w.+-]", "", name.lower().replace(" ", "_"), flags=re.ASCII)
    return f"{STORIES_HOME}{slug}/"


def _new_stories(notes: str) -> list[str]:
    """The names in the list under the heading of the new stories."""
    names = []
    inside = False
    for line in notes.splitlines():
        if line.startswith("#"):
            inside = bool(_NEW_STORIES.search(line))
        elif inside and (item := _LIST_ITEM.fullmatch(line.strip())):
            linked = _LINKED.fullmatch(item[1])
            names.append(clean_html(linked[1] if linked else item[1]))
    return list(filter(None, names))


def splunk_releases(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """Each release of the detection content: how much is in it, and its new stories by name."""
    rows = fetched.json()
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise SourceError("the answer is not a list of releases")
    if not rows:
        raise SourceEmpty("the list of releases is empty")
    ctx.read(source, len(rows))
    articles = []
    for row in rows:
        # The tag, because the name of a release can be empty.
        version = str(row.get("tag_name") or "")
        if not passes_title_filter(source, version) or row.get("prerelease"):
            ctx.drop(source, "filter")
            continue
        published = parse_when(str(row.get("published_at") or ""))
        if published is None:
            ctx.drop(source, "no_date")
            continue

        notes = str(row.get("body") or "")
        counts, parts = {}, []
        for name, heading, one, many in _RELEASE_COUNTS:
            found = re.search(rf"\b{heading}\s*-?\s*\[(\d+)\]", notes, re.IGNORECASE)
            if found and int(found[1]):
                number = counts[name] = int(found[1])
                plural = f"{one.rsplit(' ', 1)[0]} {many}"
                parts.append(_count(number, one, plural))
        articles.append(
            build_article(
                source,
                title=f"Splunk security content (ESCU) {version.removeprefix('v')}",
                link=str(row.get("html_url") or ""),
                published=published,
                # The notes also name every old detection that was touched. CVE ids are read from
                # the new stories alone, so a release is marked for what it adds.
                summary=f"{', '.join(parts)}." if parts else "",
                children=[
                    {"title": name, "link": _story_link(name)}
                    for name in _new_stories(notes)
                ],
                counts=counts,
            )
        )
    return articles


# Splunk Enterprise releases. The data has one row per release line, with its newest version.

_RELEASED_TITLE = re.compile(r"Splunk Enterprise (.+) released")


@dataclass(frozen=True)
class _Line:
    """One release line of Splunk Enterprise, such as 10.4."""

    name: str
    started: date
    ends: date | None  # the end of support date, when there is one
    newest: str
    newest_on: date
    notes: str  # the release notes, or an empty string

    @classmethod
    def read(cls, row: Any) -> "_Line | None":
        """One row of the data, or None when it does not hold what it should."""
        try:
            line = cls(
                name=row["name"],
                started=date.fromisoformat(row["releaseDate"]),
                ends=date.fromisoformat(row["eolFrom"]) if row.get("eolFrom") else None,
                newest=row["latest"]["name"],
                newest_on=date.fromisoformat(row["latest"]["date"]),
                notes=row["latest"].get("link") or "",
            )
            versions = _VERSION.fullmatch(line.name) and _VERSION.fullmatch(line.newest)
        except (AttributeError, KeyError, TypeError, ValueError):
            return None
        return line if versions else None


def _notes_link(source: Source, line: _Line, version: str) -> str:
    # A line keeps one release notes page, so the version makes the link of each release its own.
    page = line.notes if is_https(line.notes) else source.home
    return f"{page}#{version}"


def _support(lines: list[_Line], today: date) -> str:
    """When support ends, or ended, for each of these release lines."""
    sentences = []
    for verb, chosen in (
        ("ends", [line for line in lines if line.ends and line.ends > today]),
        ("ended", [line for line in lines if line.ends and line.ends <= today]),
    ):
        if chosen:
            dates = (f"{_long_date(line.ends)} for {line.name}" for line in chosen)
            sentences.append(f"Support {verb} on {_listed(dates)}.")
    return " ".join(sentences)


def _released(
    source: Source, day: date, versions: dict[str, _Line], today: date
) -> Article:
    """The versions that came out on one day."""
    ordered = sorted(versions, key=_in_order, reverse=True)
    links = {
        version: _notes_link(source, versions[version], version) for version in ordered
    }
    lines = [versions[version] for version in ordered]
    new = [
        f"{line.name} is a new release line." for line in lines if line.started == day
    ]
    several = len(ordered) > 1
    return build_article(
        source,
        title=f"Splunk Enterprise {_listed(ordered)} released",
        link=f"{source.home}#{day.isoformat()}" if several else links[ordered[0]],
        published=day,
        summary=" ".join([*new, _support(lines, today)]).strip(),
        children=[
            {"title": f"Splunk Enterprise {version} release notes", "link": link}
            for version, link in links.items()
            if several
        ],
    )


def _support_ended(
    source: Source, line: _Line, lines: list[_Line], today: date
) -> Article:
    supported = [
        other.name
        for other in lines
        if other.started <= today and other.ends and other.ends > today
    ]
    summary = f"{line.newest} is the newest version of {line.name}."
    if supported:
        summary += f" Still supported: {_listed(supported)}."
    return build_article(
        source,
        title=f"Splunk Enterprise {line.name}: support ended",
        link=f"{source.home}#{line.name}",
        published=line.ends,
        summary=summary,
    )


def splunk_enterprise(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """One item for each day with new versions, and one for each line whose support has ended."""
    payload = fetched.json()
    result = payload.get("result") if isinstance(payload, dict) else None
    rows = result.get("releases") if isinstance(result, dict) else None
    if not isinstance(rows, list):
        raise SourceError("the answer has no list of releases")
    ctx.read(source, len(rows))
    lines = [line for line in map(_Line.read, rows) if line]
    ctx.drop(source, "invalid", len(rows) - len(lines))
    if not lines:
        raise SourceError("no release in the list can be read")
    lines.sort(key=lambda line: _in_order(line.name), reverse=True)

    today = ctx.now.date()
    days: dict[date, dict[str, _Line]] = defaultdict(dict)
    for line in lines:
        if line.newest_on <= today:
            days[line.newest_on][line.newest] = line

    # The data forgets a version when the next one of its line comes out. The last file still
    # names it, so a version stays on the page for as long as any other item.
    for before in ctx.previous_by_source.get(source.id, []):
        title = _RELEASED_TITLE.fullmatch(before["title"])
        day = datetime.fromisoformat(before["published"]).date()
        for version in _VERSION.findall(title[1]) if title else []:
            for line in lines:
                if version.startswith(f"{line.name}.") and _in_order(
                    version
                ) < _in_order(line.newest):
                    days[day][version] = line

    ended = [line for line in lines if line.ends and line.ends <= today]
    return [_released(source, day, days[day], today) for day in days] + [
        _support_ended(source, line, lines, today) for line in ended
    ]


APACHE = {
    "terms": "Apache 2.0",
    "terms_url": "https://github.com/splunk/security_content/blob/develop/LICENSE",
}

SOURCES = (
    Source(
        id="splunk_security",
        name="Splunk security advisories",
        # The only address Splunk offers to a feed reader (https://advisory.splunk.com/faqs).
        # Its site has the advisories as JSON too, and does not invite anyone to read that.
        url="https://advisory.splunk.com/feed.xml",
        vendor="Splunk",
        group="Splunk",
        kind="advisory",
        product="splunk",
        window_days=90,  # one batch a month, so 30 days can hold a single advisory
        max_entries=30,
        drop_titles=(r"\bAdvance Notice of Publication\b",),
        home="https://advisory.splunk.com/",
        # No robots, but its advisory FAQ invites RSS readers.
        terms="Splunk website terms",
        terms_url="https://www.splunk.com/en_us/legal/terms/terms-of-use.html",
        handler=splunk_advisories,
    ),
    Source(
        id="splunk_stories",
        name="Splunk analytic stories",
        url="https://research.splunk.com/stories/index.xml",
        vendor="Splunk",
        group="Splunk",
        kind="detection",
        product="splunk",
        window_days=90,
        max_entries=20,
        body=True,
        home=STORIES_HOME,
        handler=splunk_stories,
        **APACHE,
    ),
    Source(
        id="splunk_escu",
        name="Splunk security content releases",
        url="https://api.github.com/repos/splunk/security_content/releases?per_page=10",
        vendor="Splunk",
        group="Splunk",
        kind="detection",
        product="splunk",
        window_days=90,
        max_entries=5,
        keep_titles=(r"^v?\d+\.\d+",),  # a release is named after its version
        home="https://github.com/splunk/security_content/releases",
        source_kind="json",
        handler=splunk_releases,
        **APACHE,
    ),
    Source(
        id="splunk_enterprise",
        name="Splunk Enterprise releases (endoflife.date)",
        # Version 1 of the API. The older one has no link to the release notes of any line that
        # is still supported.
        url="https://endoflife.date/api/v1/products/splunk/",
        vendor="endoflife.date",
        group="Splunk",
        kind="change",
        product="splunk",
        home="https://endoflife.date/splunk",
        terms="MIT",
        terms_url="https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE",
        source_kind="json",
        handler=splunk_enterprise,
    ),
)

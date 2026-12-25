"""What's new pages and advanced hunting schema changes, all kind "change"."""

import re
from calendar import month_abbr, month_name, monthrange
from collections import defaultdict
from collections.abc import Sequence
from datetime import date, datetime, timedelta

from newsfeed.context import Context
from newsfeed.feeds import build_article, parse_when
from newsfeed.http import Fetched
from newsfeed.model import Article, Source, SourceEmpty, SourceError

# What's new pages, one item for each month.
#
# Microsoft Learn's terms do not allow its text to be reused, so nothing from a page is stored:
# the title and the count are ours, and the reader follows the link.

NEWEST_MONTHS = 2

# An item covers a whole month and grows during it. With the usual 30 days a month first seen on
# the 1st would leave the page while its last entries were still news.
MONTH_WINDOW_DAYS = 60

_MONTHS = {month_abbr[number].lower(): number for number in range(1, 13)}
_CODE_BLOCK = re.compile(r"^[ \t]*```.*?^[ \t]*```", re.MULTILINE | re.DOTALL)
_SECTION = re.compile(r"^## +(.+?)[ \t]*$", re.MULTILINE)
_MONTH_HEADING = re.compile(rf"({'|'.join(_MONTHS)})[a-z]* (20\d\d)", re.IGNORECASE)
_YEAR = re.compile(r"\b20\d\d\b")
_CHANGED = re.compile(r"^updated_at: *(\S+)", re.MULTILINE)
_ENTRY_HEADING = re.compile(r"^### ", re.MULTILINE)
_BULLET = re.compile(r"^[-*] ", re.MULTILINE)
_TABLE_ROWS = re.compile(r"^\|.*\n\|[ :|-]+\n((?:\|.*\n?)*)", re.MULTILINE)


def count_entries(section: str) -> int:
    """
    How many entries one month lists. Most pages give each entry a heading, sometimes with a
    list or a table of the same entries above. The others have one bullet or one table row for
    each. What is indented belongs to the entry above it.
    """
    if headings := len(_ENTRY_HEADING.findall(section)):
        return headings
    rows = sum(len(table.splitlines()) for table in _TABLE_ROWS.findall(section))
    return max(len(_BULLET.findall(section)), rows)


def month_sections(page: str) -> dict[date, tuple[str, str]]:
    """The first day of each month a page has a section for: (anchor, text), newest first."""
    parts = _SECTION.split(_CODE_BLOCK.sub("", page.replace("\r\n", "\n")))
    months: dict[date, tuple[str, str]] = {}
    for heading, text in zip(parts[1::2], parts[2::2], strict=True):
        if found := _MONTH_HEADING.fullmatch(heading):
            first = date(int(found[2]), _MONTHS[found[1].lower()], 1)
            months.setdefault(first, (heading.lower().replace(" ", "-"), text))
    return dict(sorted(months.items(), reverse=True))


def _newest_heading(page: str) -> str:
    """The first section heading with a year in it, which on every page is the newest month."""
    headings = _SECTION.findall(_CODE_BLOCK.sub("", page.replace("\r\n", "\n")))
    return next((heading for heading in headings if _YEAR.search(heading)), "")


def _first_met(
    month: date, changed: date | None, is_newest: bool, now: datetime
) -> date | None:
    """The date for a month that is not in the last file, from the day the page last changed."""
    if month + timedelta(days=MONTH_WINDOW_DAYS) < now.date():
        # It has already aged out, and must not come back with a later date.
        return month
    if is_newest or not changed:
        return changed
    # The page last changed for the month above this one.
    return min(changed, month.replace(day=monthrange(month.year, month.month)[1]))


def learn_whats_new(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """One item for each of the newest months on a page: a count and a link to its section."""
    page = fetched.text()
    months = month_sections(page)
    if not months:
        raise SourceEmpty("the page has no month sections")
    if not _MONTH_HEADING.fullmatch(_newest_heading(page)):
        # Written another way ("December, 2026"), the newest month would be missed in silence,
        # because the older ones still read.
        raise SourceError("the newest month's heading has changed its form")
    stamp = _CHANGED.search(page)
    changed = parse_when(stamp[1]) if stamp else None
    changed_day = changed.date() if isinstance(changed, datetime) else changed

    product = source.name.removesuffix(" what's new")
    newest = list(months.items())[:NEWEST_MONTHS]
    ctx.read(source, len(newest))
    articles = []
    for month, (anchor, text) in newest:
        entries = count_entries(text)
        if not entries:
            ctx.drop(source, "invalid")
            continue
        link = f"{source.home}#{anchor}"
        before = ctx.previous_by_link.get(link, {})
        published = parse_when(before.get("published")) or _first_met(
            month, changed_day, month == newest[0][0], ctx.now
        )
        if not published:
            ctx.drop(source, "no_date")
            continue
        grown = before and entries > (before.get("counts") or {}).get("entries", 0)
        articles.append(
            build_article(
                source,
                title=f"{product}: what's new, {month_name[month.month]} {month.year}",
                link=link,
                published=(
                    published.date() if isinstance(published, datetime) else published
                ),
                updated=(changed if grown else None) or before.get("updated"),
                summary=f"{entries} {'entry' if entries == 1 else 'entries'}.",
                counts={"entries": entries},
            )
        )
    if not articles and not ctx.results[source.id].dropped["no_date"]:
        raise SourceEmpty("no entries under the newest months")
    return articles


def _learn(name: str, page: str, product: str) -> Source:
    home = f"https://learn.microsoft.com/en-us/{page}"
    return Source(
        id=f"learn_whats_new_{product.replace('-', '_')}",
        name=f"{name} what's new",
        url=f"{home}?accept=text/markdown",
        vendor="Microsoft",
        group="Microsoft",
        kind="change",
        product=product,
        window_days=MONTH_WINDOW_DAYS,
        max_entries=NEWEST_MONTHS,
        source_kind="page",
        home=home,
        # A count and a link, and none of the text.
        terms="Microsoft Learn terms of use",
        terms_url="https://learn.microsoft.com/en-us/legal/termsofuse",
        handler=learn_whats_new,
    )


# Changes to the advanced hunting schema, one item for each day XDRInternals collected it.

XDR_CHANGES_PAGE = "https://xdrinternals.com/schema/changes/"
XDR_SITEMAP = "https://xdrinternals.com/sitemap.xml"

# Columns every Log Analytics table has. They come and go in the data by the dozen and tell a
# reader nothing. The rest of them start with an underscore.
_SYSTEM_COLUMNS = {
    "TenantId",
    "Type",
    "SourceSystem",
    "TimeGenerated",
    "MachineGroup",
}
_ACTION = re.compile(
    r"Table (?P<table>added|removed) (?:to|from) tracking"
    r"|Column (?P<column>\w+) (?P<column_change>added|removed)"
    r"|Action type (?P<type_change>added|removed): (?P<type>\S.*)"
)
_TABLE_PAGE = re.compile(
    r"<loc>\s*(https://xdrinternals\.com/docs/[^<\s]+/(\w+)/)\s*</loc>"
)

# What happened to a table, in the order a reader needs it: (what the summary puts before the
# tables, the words for one name, the words for several). A table's own changes have no names.
#
# The project's first record of a table can be long after the table was released, so an item
# never calls a table new.
_COLUMNS, _TYPES = "Columns changed in", "Action types changed in"
_FIRST, _AGAIN, _GONE = "table added", "table added again", "table removed"
_WORDS = {
    "column added": (_COLUMNS, "column added", "columns added"),
    "column removed": (_COLUMNS, "column removed", "columns removed"),
    "type added": (_TYPES, "action type added", "action types added"),
    "type removed": (_TYPES, "action type removed", "action types removed"),
    _FIRST: ("First recorded (may be older):", "table first recorded", ""),
    _AGAIN: ("Recorded again:", "table recorded again", ""),
    _GONE: ("No longer recorded:", "table no longer recorded", ""),
}
_ORDER = list(_WORDS)

type TableChanges = dict[str, list[str]]  # a key of _WORDS: the names, if it has any


def _names(names: Sequence[str], room: int) -> str:
    """The names in a row, and how many there are beyond the ones that fit."""
    shown = len(names)
    while shown > 1 and len(", ".join(names[:shown])) > room:
        shown -= 1
    rest = len(names) - shown
    return ", ".join(names[:shown]) + (f" and {rest} more" if rest else "")


def _read_changes(
    source: Source, rows: list[object], ctx: Context
) -> dict[date, dict[str, TableChanges]]:
    """The rows by day, then by table, then by what happened."""
    dated = []
    for row in rows:
        fields = row if isinstance(row, dict) else {}
        table, action = str(fields.get("Table")), str(fields.get("Action"))
        day = parse_when(str(fields.get("Date")))
        found = _ACTION.fullmatch(action)
        if not day:
            ctx.drop(source, "no_date")
        elif not found or not re.fullmatch(r"\w+", table):
            ctx.drop(source, "invalid")
        else:
            dated.append(
                (day.date() if isinstance(day, datetime) else day, table, found)
            )
    dated.sort(key=lambda change: change[0])

    days: dict[date, dict[str, TableChanges]] = defaultdict(
        lambda: defaultdict(lambda: defaultdict(list))
    )
    recorded: set[str] = set()
    for day, table, found in dated:
        if column := found["column"]:
            if column in _SYSTEM_COLUMNS or column.startswith("_"):
                ctx.drop(source, "filter")
            else:
                days[day][table][f"column {found['column_change']}"].append(column)
        elif found["type"]:
            days[day][table][f"type {found['type_change']}"].append(found["type"])
        elif found["table"] == "removed":
            days[day][table].setdefault(_GONE, [])
        else:
            days[day][table].setdefault(_AGAIN if table in recorded else _FIRST, [])
            recorded.add(table)
    return days


def _table_line(table: str, changes: TableChanges) -> str:
    """One table's changes: "EmailEvents: columns added: A, B; column removed: C"."""
    parts = []
    for what in sorted(changes, key=_ORDER.index):
        _, one, several = _WORDS[what]
        names = changes[what]
        if names:
            label = one if len(names) == 1 else several
            parts.append(f"{label}: {_names(names, 200)}")
        else:
            parts.append(one)
    return f"{table}: {'; '.join(parts)}"


def _day_words(tables: dict[str, TableChanges], day: date) -> tuple[str, str]:
    """The title and the summary for one day."""
    groups: dict[str, list[str]] = defaultdict(list)
    for table, changes in tables.items():
        for lead in dict.fromkeys(_WORDS[what][0] for what in changes):
            groups[lead].append(table)
    # A table met for the first time has not changed as far as anyone knows.
    verb = "first recorded" if set(groups) == {_WORDS[_FIRST][0]} else "changed"
    title = (
        f"Advanced hunting schema: {len(tables)} {'table' if len(tables) == 1 else 'tables'} "
        f"{verb} on {day.day} {month_name[day.month]} {day.year}"
    )
    summary = " ".join(
        f"{lead} {_names(names, 110)}." for lead, names in groups.items()
    )
    return title, summary


def xdr_schema_changes(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """One item for each collection day that changed a table, with a line for each table."""
    rows = fetched.json()
    if not isinstance(rows, list):
        raise SourceError("the answer is not a list of changes")
    if not rows:
        raise SourceEmpty("the list of changes is empty")
    ctx.read(source, len(rows))
    days = _read_changes(source, rows, ctx)

    # Without the sitemap a table that was on the page before keeps its link, because a new link
    # would mark the whole day as new again.
    pages = {
        name.lower(): url
        for url, name in _TABLE_PAGE.findall(ctx.fetch(XDR_SITEMAP).text())
    }
    articles = []
    for day, unordered in days.items():
        tables = dict(
            sorted(
                unordered.items(),
                key=lambda item: (min(map(_ORDER.index, item[1])), item[0].lower()),
            )
        )
        link = f"{XDR_CHANGES_PAGE}#{day.isoformat()}"
        before = {
            child["title"]: child["link"]
            for child in ctx.previous_by_link.get(link, {}).get("children") or []
        }
        children = []
        for table, changes in tables.items():
            line = _table_line(table, changes)
            page = pages.get(table.lower()) or before.get(line) or XDR_CHANGES_PAGE
            children.append({"title": line, "link": page})
        title, summary = _day_words(tables, day)
        articles.append(
            build_article(
                source,
                title=title,
                link=link,
                published=day,
                summary=summary,
                children=children,
            )
        )
    return articles


SOURCES: tuple[Source, ...] = (
    _learn("Defender XDR", "defender-xdr/whats-new", "defender-xdr"),
    _learn("Sentinel", "azure/sentinel/whats-new", "sentinel"),
    _learn(
        "Defender for Endpoint",
        "defender-endpoint/whats-new-in-microsoft-defender-endpoint",
        "defender-endpoint",
    ),
    _learn(
        "Defender for Office 365",
        "defender-office-365/defender-for-office-365-whats-new",
        "defender-office",
    ),
    _learn(
        "Defender for Identity", "defender-for-identity/whats-new", "defender-identity"
    ),
    _learn(
        "Defender for Cloud Apps",
        "defender-cloud-apps/release-notes",
        "defender-cloud-apps",
    ),
    _learn(
        "Defender for Cloud",
        "azure/defender-for-cloud/release-notes",
        "defender-cloud",
    ),
    _learn("Entra", "entra/fundamentals/whats-new", "entra"),
    _learn(
        "Exposure Management",
        "security-exposure-management/whats-new",
        "exposure-management",
    ),
    _learn(
        "Security Copilot",
        "copilot/security/whats-new-copilot-security",
        "security-copilot",
    ),
    Source(
        id="xdr_schema_changes",
        name="XDRInternals schema changes",
        url="https://xdrinternals.com/SchemaChanges.json",
        vendor="XDRInternals",
        group="Microsoft",
        kind="change",
        product="defender-xdr",
        home=XDR_CHANGES_PAGE,
        # The licence on GitHub covers a PowerShell module of the same name, and not this file.
        # The site offers the file for download.
        terms="No licence stated",
        terms_url="https://xdrinternals.com/sources/",
        source_kind="json",
        handler=xdr_schema_changes,
    ),
)

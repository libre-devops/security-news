"""
What the pipeline adds to an article that its source does not say: the CVE ids it names, whether
CISA lists them as exploited, their EPSS scores, and when the page first had the article.
"""

import gzip
import io
import re
import zlib
from collections.abc import Callable, Iterable, Iterator
from datetime import date, timedelta
from typing import Any

from newsfeed.context import Context
from newsfeed.model import EPSS_URL, KEV_URLS, MAX_CVES, Article, SourceError
from newsfeed.text import actions_warning, clean_html, cve_ids, log_text, truncate

KEV_RECENT_DAYS = 90

# The download is 3 MB and unpacks to 13 MB, one line of about 30 bytes for each CVE.
EPSS_MAX_BYTES = 10 * 1024 * 1024
EPSS_MAX_UNPACKED_BYTES = 64 * 1024 * 1024
EPSS_MAX_LINE_BYTES = 1024
EPSS_COLUMNS = ("cve", "epss", "percentile")

type Row = dict[str, Any]
# A block of feeds.json, and a row for each CVE id.
type Table = tuple[Row, dict[str, Row]]


def _has_grown(article: Article, before: Article) -> bool:
    """Whether a grouped item holds something it did not hold in the previous file."""
    known = {child.get("link") for child in before.get("children") or []}
    if any(child["link"] not in known for child in article.get("children") or []):
        return True
    counted = before.get("counts") or {}
    return any(
        count > counted.get(name, 0)
        for name, count in (article.get("counts") or {}).items()
    )


def add_first_seen(articles: list[Article], ctx: Context) -> None:
    """
    Set first_seen on every article: when this pipeline first met its link.

    A new link takes the time of the run. So does a grouped item that has grown, because there is
    news in it. On the first run of all, when the previous file has no first_seen anywhere, every
    article takes its own date: nothing should look new only because this field is.
    """
    first_run = not any(
        "first_seen" in article for article in ctx.previous_by_link.values()
    )
    now = ctx.now.isoformat()
    for article in articles:
        before = ctx.previous_by_link.get(article["link"])
        if first_run:
            article["first_seen"] = article["published"]
        elif before is None or _has_grown(article, before):
            article["first_seen"] = now
        else:
            article["first_seen"] = before.get("first_seen") or article["published"]


def _day(value: object) -> date | None:
    try:
        return date.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None


def read_kev(catalogue: Any, today: date) -> Table:
    """
    The kev block, and the row for every id in CISA's catalogue. Raises SourceError when this is
    not the catalogue: an empty one would take every mark off the page.
    """
    try:
        # A row with no id costs only itself, as it does in the CISA source.
        listed = [e for e in catalogue["vulnerabilities"] if e.get("cveID")]
        version = clean_html(str(catalogue["catalogVersion"]))[:40]
    except (AttributeError, KeyError, TypeError) as ex:
        raise SourceError("the answer is not the KEV catalogue") from ex

    since = today - timedelta(days=KEV_RECENT_DAYS)
    rows: dict[str, Row] = {}
    recent = []
    for entry in listed:
        cve_id, added = entry["cveID"], _day(entry.get("dateAdded"))
        if not added or cve_ids(str(cve_id)) != [cve_id] or cve_id in rows:
            continue
        due = _day(entry.get("dueDate"))
        dates = {"due": due.isoformat()} if due else {}
        known = {"ransomware": entry.get("knownRansomwareCampaignUse") == "Known"}
        rows[cve_id] = {"kev": added.isoformat()} | dates | known
        if since <= added <= today + timedelta(days=1):
            words = {
                "vendor": entry.get("vendorProject"),
                "product": entry.get("product"),
                "name": entry.get("vulnerabilityName"),
            }
            words = {key: truncate(clean_html(str(v))) for key, v in words.items() if v}
            facts = {"added": added.isoformat()} | dates | known
            recent.append({"id": cve_id} | words | facts)
    if not rows:
        raise SourceError("the KEV catalogue holds no entries")
    recent.sort(key=lambda item: item["added"], reverse=True)
    block = {"version": version, "count": len(rows), "status": "ok", "recent": recent}
    return block, rows


def _unpacked_lines(packed: bytes) -> Iterator[str]:
    """
    The lines of a gzip file, one at a time. It stops at a size no real file has: a few packed
    megabytes can unpack to more than the machine holds.
    """
    size = 0
    with gzip.open(io.BytesIO(packed)) as stream:
        while line := stream.readline(EPSS_MAX_LINE_BYTES):
            size += len(line)
            if size > EPSS_MAX_UNPACKED_BYTES:
                raise SourceError(f"over {EPSS_MAX_UNPACKED_BYTES:,} bytes unpacked")
            yield line.decode("ascii", errors="replace").rstrip("\r\n")


def _share(value: str) -> float | None:
    """A number from 0 to 1 to four places, or None."""
    try:
        number = float(value)
    except ValueError:
        return None
    return round(number, 4) if 0 <= number <= 1 else None  # nan is not either


def read_epss(packed: bytes, wanted: set[str]) -> Table:
    """
    The epss block of feeds.json, and the scores of the wanted ids. The file scores every CVE
    there is, so the rest are passed over as they are read. Raises SourceError when it is not the
    score file.
    """
    scores: dict[str, Row] = {}
    count = 0
    try:
        lines = _unpacked_lines(packed)
        about = next(lines, "")
        model = re.search(r"model_version:([\w.-]{1,40})", about)
        day = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", about)
        if tuple(next(lines, "").split(",")) != EPSS_COLUMNS or not day:
            raise SourceError("the answer is not the EPSS score file")
        for count, line in enumerate(lines, 1):
            cve_id, _, numbers = line.partition(",")
            if cve_id not in wanted:
                continue
            epss, pct = map(_share, (numbers + ",").split(",")[:2])
            if epss is not None and pct is not None:
                scores[cve_id] = {"epss": epss, "pct": pct}
    except (OSError, EOFError, zlib.error) as ex:
        raise SourceError(f"cannot be unpacked ({type(ex).__name__})") from ex
    if not count:
        raise SourceError("the EPSS score file holds no scores")
    block: Row = {"date": day[1]}
    if model:
        block["model"] = model[1]
    return block | {"status": "ok"}, scores


def _load(
    name: str, fields: tuple[str, ...], ctx: Context, read: Callable[[], Table]
) -> Table:
    """
    One table, or what the last file held of it. A download that fails must not take the marks
    off the page, and must not cost the run.
    """
    try:
        return read()
    except SourceError as ex:
        print(f"{name} table: {ex}. Keeping what the last run had.")
        actions_warning("Table not read", f"{name}: {ex}")
    before = ctx.previous.get("cves") or {}
    rows = {
        cve_id: {field: row[field] for field in fields if field in row}
        for cve_id, row in before.items()
    }
    block = (ctx.previous.get(name) or {}) | {"status": "error"}
    return block, {cve_id: row for cve_id, row in rows.items() if row}


def load_kev(ctx: Context) -> Table:
    """CISA's catalogue of exploited vulnerabilities. The CISA source reads the same download."""
    today = ctx.now.date()
    block, rows = _load(
        "kev",
        ("kev", "due", "ransomware"),
        ctx,
        lambda: read_kev(ctx.fetch_first(*KEV_URLS).json(), today),
    )
    # Once more, for a block that came from the last file: it ages like everything else.
    since = (today - timedelta(days=KEV_RECENT_DAYS)).isoformat()
    recent = [item for item in block.get("recent") or [] if item["added"] >= since]
    return block | {"recent": recent}, rows


def load_epss(ctx: Context, wanted: set[str]) -> Table:
    """The day's EPSS scores: how likely each CVE is to be exploited in the next 30 days."""

    def read() -> Table:
        fetched = ctx.fetch(EPSS_URL, max_bytes=EPSS_MAX_BYTES)
        if fetched.error:
            raise SourceError(fetched.error)
        return read_epss(fetched.body, wanted)

    return _load("epss", ("epss", "pct"), ctx, read)


def add_cves(articles: Iterable[Article], exploited: Iterable[str]) -> None:
    """
    Put on every article the CVE ids it names. An article carried over from the last file has
    only its stored text, so the ids found when it was read are kept.
    """
    exploited = set(exploited)
    for article in articles:
        found = cve_ids(
            *article.get("cves", []),
            article["title"],
            article["summary"],
            article.get("_text", ""),
            article.get("body", ""),
            *(child["title"] for child in article.get("children") or []),
        )
        if len(found) > MAX_CVES:
            # A round-up can name a hundred. The exploited ones matter most, then the newest.
            found.sort(key=lambda i: (i in exploited, *map(int, i[4:].split("-"))))
            found = sorted(found[-MAX_CVES:])
        if found:
            article["cves"] = found


def enrich(articles: list[Article], ctx: Context) -> dict[str, Any]:
    """
    Add to the articles in place, and return the blocks of feeds.json that describe the CVE ids
    they name: {"cves": ..., "kev": ..., "epss": ...}. A fresh article still has its whole text
    under "_text", cut from what is written.
    """
    add_first_seen(articles, ctx)
    kev, exploited = load_kev(ctx)
    add_cves(articles, exploited)

    wanted = {cve_id for article in articles for cve_id in article.get("cves", [])}
    wanted |= {item["id"] for item in kev["recent"]}
    epss, scores = load_epss(ctx, wanted)
    cves = {
        cve_id: exploited.get(cve_id, {}) | scores.get(cve_id, {})
        for cve_id in sorted(wanted)
    }

    marked = sum("kev" in row for row in cves.values())
    print(
        f"CVE ids: {len(cves)}, {marked} in the KEV catalogue {log_text(kev.get('version', ''))}, "
        f"{sum('epss' in row for row in cves.values())} with an EPSS score of "
        f"{epss.get('date', 'no date')}"
    )
    return {"cves": cves, "kev": kev, "epss": epss}

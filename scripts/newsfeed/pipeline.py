"""One run: read every source, keep what is current, check it, write it and say what happened."""

import argparse
import io
import json
import sys
import time
import traceback
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from newsfeed import enrich, outputs
from newsfeed.classify import GENERAL, PRODUCTS, product_tag
from newsfeed.context import Context
from newsfeed.feeds import default_handler
from newsfeed.http import Fetched
from newsfeed.model import (
    HARD_CUT_DAYS,
    KINDS,
    Article,
    Source,
    SourceError,
    SourceProblem,
    SourceResult,
    validate,
)
from newsfeed.sources import SOURCES
from newsfeed.text import actions_warning, log_text, truncate

DATA_DIR = Path("data")
WORKERS = 8
MAX_LISTED = 10  # titles printed under "added" and "removed"


def load_previous(out: Path, named: Path | None = None) -> dict[str, Any]:
    """
    The last feeds.json: the named one, or the one in the output folder, or the site's own when
    that folder has none yet, as on the first run into a scratch folder.
    """
    for path in [named] if named else [out / "feeds.json", DATA_DIR / "feeds.json"]:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            print(f"Cannot read the previous {path.name}. Starting without it.")
            return {}
        return payload if isinstance(payload, dict) else {}
    return {}


def _newest_first(articles: list[Article]) -> list[Article]:
    # A stable sort, so articles of the same moment stay in the order of the source list.
    return sorted(articles, key=lambda article: article["published"], reverse=True)


def _is_valid(article: Article, result: SourceResult) -> bool:
    """Check one article. A bad one is counted, and named in the log with what is wrong."""
    wrong = validate(article)
    if wrong:
        result.dropped["invalid"] += 1
        source, title = article.get("source_id"), log_text(article.get("title"))
        print(f"{source}: dropped, {', '.join(wrong)} not valid: {title}")
    return not wrong


def _is_old(article: Article, cutoff: datetime) -> bool:
    """Whether an article is past its window. One dated by the day has the whole of its last day."""
    when = datetime.fromisoformat(article["published"])
    if article.get("date_only"):
        return when.date() < cutoff.date()
    return when < cutoff


def select(
    source: Source, articles: list[Article], ctx: Context, result: SourceResult
) -> list[Article]:
    """What stays of a source's articles: valid, inside the window, once per link, up to the cap."""
    # A day of room, for a date that is already tomorrow's somewhere.
    latest = ctx.now + timedelta(days=1)
    valid = []
    for given in articles:
        article = {
            name: value for name, value in given.items() if value not in (None, [], {})
        }
        if not _is_valid(article, result):
            continue
        if datetime.fromisoformat(article["published"]) > latest:
            # A mistyped year would hold the top of the page until that day came.
            result.dropped["invalid"] += 1
            day, title = article["published"][:10], log_text(article["title"])
            print(f"{source.id}: dropped, dated {day}: {title}")
            continue
        valid.append(article)

    ordered = _newest_first(valid)
    if ordered:
        result.newest = ordered[0]["published"][:10]

    days = min(source.window_days, HARD_CUT_DAYS)
    cutoff = ctx.now - timedelta(days=days)
    kept: dict[str, Article] = {}
    for article in ordered:
        if _is_old(article, cutoff):
            result.dropped["window"] += 1
        elif article["link"] in kept:
            result.dropped["duplicate"] += 1
        elif len(kept) == source.max_entries:
            result.dropped["cap"] += 1
        else:
            kept[article["link"]] = article
    return list(kept.values())


def previous_items(source: Source, ctx: Context) -> list[Article]:
    """
    What the last file held from a source, for a run in which it gave nothing. The items take the
    source's present name and rules, and still age out.
    """
    items = []
    for before in ctx.previous_by_source.get(source.id, []):
        article: Article = before | {
            "source": source.name,
            "source_group": source.group,
            "vendor": source.vendor,
            "summary": truncate(before.get("summary") or "") if source.excerpt else "",
        }
        if "kind" not in before:
            # From the script before this one. It gave vendor tags for a word in the text, and one
            # of its ids has changed since.
            article["kind"] = source.kind
            found = {product["id"]: product for product in before.get("products") or []}
            still = [
                product
                for product_id, product in found.items()
                if PRODUCTS.get(product_id, {}).get("patterns")
                or product_id == source.product
            ]
            article["products"] = still or [product_tag(source.product or GENERAL)]
            article["tags"] = [product["name"] for product in article["products"]]
        if not source.body:
            article.pop("body", None)
            article.pop("links", None)
        items.append(article)
    return select(source, items, ctx, SourceResult())


def run_source(source: Source, ctx: Context) -> list[Article]:
    """
    Read one source and return the articles it keeps. Nothing a source does can stop the run:
    what went wrong is in ctx.results, and the list is empty.
    """
    result = ctx.results[source.id]
    started = time.monotonic()
    kept: list[Article] = []
    try:
        if source.source_kind == "graph":
            fetched = Fetched(source.url)  # the handler signs in and asks for itself
        else:
            fetched = ctx.fetch_first(source.url, *source.mirrors)
        result.http_status = fetched.status
        if fetched.error:
            raise SourceError(fetched.error)
        articles = (source.handler or default_handler)(source, fetched, ctx)
        if not articles and result.dropped["no_date"]:
            # Left as "ok", a feed that changes how it writes its dates would vanish in silence.
            raise SourceError("no entry has a date that can be read")
        kept = select(source, articles, ctx, result)
        if result.dropped["invalid"] and not result.newest:
            # The same, for one that changes its links or its ids.
            raise SourceError("no entry in it is valid")
    except SourceProblem as problem:
        result.status, result.detail = problem.status, str(problem)
    except Exception as ex:
        # The exception's own text may quote the source, so the page only gets its type.
        result.status = "error"
        result.detail = f"the handler failed ({type(ex).__name__})"
        for line in traceback.format_exception(ex):
            print(f"| {log_text(line, 400)}")
    result.seconds = time.monotonic() - started
    return kept


def merge(
    sources: Sequence[Source], fresh: dict[str, list[Article]], ctx: Context
) -> list[Article]:
    """
    One list, newest first, with each link once. An item read today wins over a carried one, and
    then the source that comes first in the list wins.
    """
    carried = {
        source.id: previous_items(source, ctx)
        for source in sources
        if ctx.results[source.id].status != "ok"
    }
    seen: set[str] = set()
    merged = []
    for batch in (fresh, carried):
        for source in sources:
            for article in batch.get(source.id, []):
                if article["link"] in seen:
                    ctx.results[source.id].dropped["duplicate"] += 1
                    continue
                seen.add(article["link"])
                merged.append(article)
    return _newest_first(merged)


def finish(articles: list[Article], ctx: Context) -> list[Article]:
    """Take off the working fields and check every article once more, now that it is complete."""
    finished = []
    for working in articles:
        article = {
            name: value for name, value in working.items() if not name.startswith("_")
        }
        if _is_valid(article, ctx.results[article["source_id"]]):
            finished.append(article)
    return finished


def source_rows(
    sources: Sequence[Source], articles: list[Article], ctx: Context
) -> list[dict[str, Any]]:
    """The sources block of feeds.json. Fills in each result's count of articles on the page."""
    before = {row.get("id"): row for row in ctx.previous.get("sources") or []}
    rows = []
    for source in sources:
        result = ctx.results[source.id]
        dates = [a["published"][:10] for a in articles if a["source_id"] == source.id]
        result.kept = len(dates)
        last = before.get(source.id, {})
        row = {
            "id": source.id,
            "name": source.name,
            "vendor": source.vendor,
            "group": source.group,
            "kind": source.kind,
            "home": source.home,
            "terms": source.terms,
            "terms_url": source.terms_url,
            "status": result.status,
            "detail": result.detail,
            "items": result.kept,
            "newest": result.newest or max(dates, default="") or last.get("newest"),
            "last_ok": (
                ctx.now.isoformat() if result.status == "ok" else last.get("last_ok")
            ),
        }
        rows.append(
            {name: value for name, value in row.items() if value not in (None, "")}
        )
    return rows


def print_report(sources: Sequence[Source], ctx: Context) -> None:
    """The table of every source, and a warning on the run for each one that has a fault."""
    columns = (
        "source status http read kept filter window no_date dup invalid cap newest secs"
    )
    rows = [columns.split()]
    for source in sources:
        result = ctx.results[source.id]
        dropped = [
            result.dropped[reason]
            for reason in ("filter", "window", "no_date", "duplicate", "invalid", "cap")
        ]
        cells = [
            source.id,
            result.status,
            result.http_status or "-",
            result.read,
            result.kept,
        ]
        cells += [*dropped, result.newest or "-", f"{result.seconds:.1f}"]
        rows.append([str(cell) for cell in cells])
    widths = [max(map(len, column)) for column in zip(*rows, strict=True)]
    for row in rows:
        words = [
            cell.ljust(width) if at < 2 else cell.rjust(width)
            for at, (cell, width) in enumerate(zip(row, widths, strict=True))
        ]
        print("  ".join(words).rstrip())

    for source in sources:
        result = ctx.results[source.id]
        if result.detail:
            print(f"{source.id}: {result.status}, {log_text(result.detail)}")
        if result.status in ("empty", "error"):
            actions_warning(f"Source {result.status}", f"{source.id}: {result.detail}")


def print_changes(articles: list[Article], ctx: Context) -> None:
    """What this run adds to the last file and what it takes away."""
    now = {article["link"]: article for article in articles}
    before = ctx.previous_by_link
    for label, mark, there, not_there in (
        ("Added", "+", now, before),
        ("Removed", "-", before, now),
    ):
        items = _newest_first(
            [item for link, item in there.items() if link not in not_there]
        )
        print(f"{label}: {len(items)}")
        for article in items[:MAX_LISTED]:
            print(f"  {mark} {log_text(article['title'])}")


def print_items(articles: list[Article]) -> None:
    """The dry run's output: one line for each article, under its date."""
    for article in articles:
        date, kind, source = (
            article["published"][:10],
            article["kind"],
            article["source_id"],
        )
        title, summary = log_text(article["title"]), log_text(article["summary"], 100)
        print(f"{date} | {kind} | {source} | {title} | {summary}")


def fault(sources: Sequence[Source], articles: list[Article], ctx: Context) -> str:
    """Why this run must not be published, or an empty string when it can be."""
    ok = sum(ctx.results[source.id].status == "ok" for source in sources)
    if ok * 2 < len(sources):
        return f"only {ok} of {len(sources)} sources answered"
    if not articles:
        return "there are no articles"
    return ""


def list_sources(sources: Sequence[Source] = SOURCES) -> str:
    """The source table as Markdown, for the README."""
    lines = [
        "| Source | Id | Filter | Kind | Days | At most | Terms |",
        "|---|---|---|---|---|---|---|",
    ]
    for source in sources:
        terms = (
            f"[{source.terms}]({source.terms_url})"
            if source.terms_url
            else source.terms
        )
        lines.append(
            f"| [{source.name}]({source.home}) | `{source.id}` | {source.group} "
            f"| {KINDS[source.kind]} | {source.window_days} | {source.max_entries} | {terms} |"
        )
    return "\n".join(lines)


def run(
    sources: Sequence[Source], ctx: Context, out: Path, *, dry_run: bool = False
) -> int:
    """Read the sources and write the data files. Returns the exit code."""
    for source in sources:
        ctx.results[source.id] = (
            SourceResult()
        )  # here, so the threads only ever look them up
    print(f"{outputs.SITE_NAME}: reading {len(sources)} sources")
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        found = pool.map(lambda source: run_source(source, ctx), sources)
        fresh = {source.id: kept for source, kept in zip(sources, found, strict=True)}

    articles = merge(sources, fresh, ctx)
    # The dry run prints none of what the enrichment adds, so it does not download the tables.
    blocks = {} if dry_run else enrich.enrich(articles, ctx)
    articles = finish(articles, ctx)
    rows = source_rows(sources, articles, ctx)

    if dry_run:
        print_items(articles)
    print_report(sources, ctx)

    problem = fault(sources, articles, ctx)
    if problem:
        print(f"Nothing written: {problem}.")
        return 1
    if dry_run:
        print(f"Dry run, nothing written: {len(articles)} articles.")
        return 0

    print_changes(articles, ctx)
    payload = outputs.build_payload(articles, rows, blocks, ctx.now.isoformat())
    outputs.write_all(payload, out)
    print(f"Done: {len(articles)} articles written to {out}.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """The command line."""
    parser = argparse.ArgumentParser(
        description="Rebuild the data files of the security news page."
    )
    parser.add_argument(
        "--out",
        type=Path,
        metavar="DIR",
        help="where the data files go",
    )
    parser.add_argument(
        "--previous",
        type=Path,
        metavar="FILE",
        help="the feeds.json of the last run (default: the one in DIR, then the site's own)",
    )
    parser.add_argument(
        "--only", metavar="ID,ID", help="read these sources and no others"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="print the items, write nothing"
    )
    parser.add_argument(
        "--list-sources", action="store_true", help="print the source table as Markdown"
    )
    options = parser.parse_args(argv)

    if options.list_sources:
        print(list_sources())
        return 0

    if options.previous and not options.previous.is_file():
        parser.error(f"no such file: {options.previous}")

    sources: Sequence[Source] = SOURCES
    out = options.out or DATA_DIR
    if options.only:
        if not (options.out or options.dry_run):
            parser.error(
                "--only needs --out or --dry-run: written to the site's own folder, "
                "these sources would replace all the others"
            )
        wanted = {name.strip() for name in options.only.split(",") if name.strip()}
        unknown = wanted - {source.id for source in SOURCES}
        if unknown:
            parser.error(f"no source with the id {', '.join(sorted(unknown))}")
        sources = [source for source in SOURCES if source.id in wanted]

    # A title can hold any character, and a console that cannot show one must not end the run.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="replace")
    previous = load_previous(out, options.previous)
    ctx = Context(datetime.now(UTC).replace(microsecond=0), previous)
    return run(sources, ctx, out, dry_run=options.dry_run)

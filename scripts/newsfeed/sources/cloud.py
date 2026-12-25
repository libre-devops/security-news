"""Security bulletins from AWS and Google Cloud, and HashiCorp's, which are not read yet."""

import re
from datetime import date, datetime

from newsfeed.context import Context
from newsfeed.feeds import Entry, entry_article, parse_when, read_entries
from newsfeed.http import Fetched
from newsfeed.model import Article, Source
from newsfeed.text import clean_body, clean_html, truncate

# A title that is a whole sentence is cut here. The longest seen is a paragraph.
MAX_GCP_TITLE_LENGTH = 180

# AWS puts the bulletin's number and date above the text, and a link to the same page below it.
_AWS_ABOVE = re.compile(
    r"^.*?<b>\s*Description:\s*</b>\s*(?:</p>)?", re.IGNORECASE | re.DOTALL
)
_AWS_BELOW = re.compile(
    r"<p>\s*<b>\s*<a\s[^>]*>\s*Refer to the article.*$", re.IGNORECASE | re.DOTALL
)

_GCP_PUBLISHED = re.compile(r"\bPublished:\s*(\d{4}-\d{2}-\d{2})\b")
# A table of one row: description, severity, notes. Only the first cell is prose.
_GCP_ROW = re.compile(
    r"<td[^>]*>(?P<text>.*?)</td>\s*<td[^>]*>\s*(?P<severity>[A-Z][a-z]{2,12})\s*</td>",
    re.DOTALL,
)
_GCP_UPDATE = re.compile(r"\b(\d{4}-\d{2}-\d{2}) Update:")
# Paragraphs that are not part of the text: its headings and its date.
_GCP_LABEL = re.compile(r"^(?:Description|What [^.]*\?|Published: [\d-]+)$")
_LIST_STEP = re.compile(r"\s*</li>\s*<li[^>]*>")
# "According to VMware security advisory VMSA-2026-0012, multiple ...": the title starts at the
# news.
_GCP_PREAMBLE = re.compile(r"^(?:According to|Per) [^,]{1,100}, ")
# A stop, then a capital: "26.15.1", "Node.js" and "e.g. a pod" do not end a sentence.
_SENTENCE = re.compile(r"^.+?(?<!\be\.g)(?<!\bi\.e)(?<!U\.S)[.!?](?=\s+[A-Z0-9])")

_HCSEC_UPDATED = re.compile(r"\s*\(Updated: ([A-Z][a-z]+ \d{1,2}, \d{4})\)$")
_HCSEC_LABELS = re.compile(
    r"^(?:Bulletin ID|Affected Products / Versions|Publication Date|Updated Date)\s*:"
    r"|^Summary$"
)


def aws_security(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """AWS bulletins, without the lines above and below the text of each one."""
    articles = []
    for entry in read_entries(source, fetched, ctx):
        html = _AWS_BELOW.sub("", _AWS_ABOVE.sub("", entry.get("summary") or ""))
        title = re.sub(r"\s+Scope: AWS$", "", clean_html(entry.get("title")))
        article = entry_article(
            entry, source, title=title, summary=html, body_html=html
        )
        if article:
            articles.append(article)
        else:
            ctx.drop(source, "no_date")
    return articles


def _sentence(paragraph: str) -> str:
    """The first sentence of a paragraph, or all of it when it holds only one."""
    found = _SENTENCE.match(paragraph)
    return found[0] if found else paragraph


def _join(paragraphs: list[str]) -> str:
    """Paragraphs as one line, each ending in a stop. A list item brings its comma with it."""
    ended = [re.sub(r"([^.:;!?])$", r"\1.", text) for text in paragraphs]
    return re.sub(r"([.:;!?]),", r"\1", " ".join(ended))


def _gcp_words(bulletin: str, cell: str) -> tuple[str, str, date | datetime | None]:
    """The title, the summary and the date of the last update, from the text of one bulletin."""
    # What has changed since stands above the text, and a rule ends it.
    updates = _GCP_UPDATE.findall(clean_html(cell))
    if updates and "<hr" in cell:
        cell = cell.partition("<hr")[2].partition(">")[2]
    paragraphs = [
        text
        for text in clean_body(_LIST_STEP.sub(", ", cell)).split("\n\n")
        if text and not (_GCP_UPDATE.match(text) or _GCP_LABEL.match(text))
    ]
    updated = parse_when(max(updates)) if updates else None
    if not paragraphs:
        return bulletin, "", updated

    text = _join(paragraphs)
    first = _sentence(paragraphs[0])
    headline = _GCP_PREAMBLE.sub("", first).rstrip(".:")
    title = f"{bulletin}: {headline[:1].upper()}{headline[1:]}"
    if len(title) <= MAX_GCP_TITLE_LENGTH and headline == first.rstrip(".:"):
        # The title has said it, so the summary goes on from there when there is more.
        text = text[len(first) :].strip() or text
    return truncate(title, MAX_GCP_TITLE_LENGTH), text, updated


def _gcp_article(source: Source, entry: Entry) -> Article | None:
    """
    One Google Cloud bulletin. The feed gives a number for a title and stamps nearly every entry
    with the time of its last build, so the title, the summary and the dates come from the text.
    """
    html = entry.get("summary") or ""
    published = _GCP_PUBLISHED.search(clean_html(html))
    row = _GCP_ROW.search(html)
    cell = row["text"] if row else html
    title, summary, updated = _gcp_words(clean_html(entry.get("title")), cell)
    return entry_article(
        entry,
        source,
        title=title,
        published=parse_when(published[1]) if published else None,
        updated=updated,
        summary=f"Severity: {row['severity']}. {summary}" if row else summary,
        body_html=cell,
    )


def gcp_security(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """Google Cloud bulletins, with the titles and dates their feed leaves out."""
    articles = []
    for entry in read_entries(source, fetched, ctx):
        article = _gcp_article(source, entry)
        if article:
            articles.append(article)
        else:
            ctx.drop(source, "no_date")
    return articles


def hashicorp_security(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """HashiCorp bulletins, from the paragraph that says what is wrong."""
    articles = []
    for entry in read_entries(source, fetched, ctx):
        title = clean_html(entry.get("title"))
        updated = _HCSEC_UPDATED.search(title)
        paragraphs = clean_body(entry.get("summary")).split("\n\n")
        article = entry_article(
            entry,
            source,
            title=_HCSEC_UPDATED.sub("", title),
            updated=(
                datetime.strptime(updated[1], "%B %d, %Y").date() if updated else None
            ),
            summary=" ".join(t for t in paragraphs if not _HCSEC_LABELS.match(t)),
            author=source.default_author,
        )
        if article:
            articles.append(article)
        else:
            ctx.drop(source, "no_date")
    return articles


# Ready, and left out of SOURCES: https://discuss.hashicorp.com/robots.txt tells every client to
# stay off /c/*.rss, which is this address, and the terms give personal use only. To read it, get
# HashiCorp's permission and add HASHICORP to SOURCES below.
HASHICORP = Source(
    id="hashicorp_security",
    name="HashiCorp Security Bulletins",
    url="https://discuss.hashicorp.com/c/security/52.rss",
    vendor="HashiCorp",
    group="HashiCorp",
    kind="advisory",
    product="hashicorp",
    window_days=90,
    max_entries=10,
    keep_titles=(r"^HCSEC-",),
    handler=hashicorp_security,
    home="https://discuss.hashicorp.com/c/security/52",
    terms="Personal use only",
    terms_url="https://discuss.hashicorp.com/tos",
)

SOURCES = (
    Source(
        id="aws_security",
        name="AWS Security Bulletins",
        url="https://aws.amazon.com/security/security-bulletins/rss/feed/",
        vendor="AWS",
        group="AWS",
        kind="advisory",
        product="aws-security",
        max_entries=10,
        body=True,
        default_author="Amazon Web Services",
        handler=aws_security,
        home="https://aws.amazon.com/security/security-bulletins/",
        # Personal use and no robots, but AWS links this feed for readers.
        terms="AWS site terms",
        terms_url="https://aws.amazon.com/terms/",
    ),
    Source(
        id="gcp_security",
        name="Google Cloud Security Bulletins",
        url="https://docs.cloud.google.com/feeds/google-cloud-security-bulletins.xml",
        vendor="Google Cloud",
        group="Google Cloud",
        kind="advisory",
        product="gcp-security",
        max_entries=10,
        body=True,
        handler=gcp_security,
        home="https://docs.cloud.google.com/support/bulletins",
        terms="CC BY 4.0",
        terms_url="https://creativecommons.org/licenses/by/4.0/",
    ),
)

"""Microsoft's blogs, advisories, roadmap, service updates and Message Center."""

import re
from datetime import date, datetime, timedelta
from typing import Any

from newsfeed.classify import (
    GENERAL,
    add_product,
    classify_products,
    names_a_product,
    product_tag,
)
from newsfeed.context import Context
from newsfeed.feeds import (
    Entry,
    build_article,
    default_handler,
    entry_article,
    entry_body_html,
    entry_dates,
    parse_feed,
    parse_when,
    passes_title_filter,
    read_entries,
)
from newsfeed.http import Fetched
from newsfeed.message_center import GRAPH_MESSAGE_CENTER_URL, message_center
from newsfeed.model import KEV_URLS, Article, Handler, Source, SourceError
from newsfeed.text import cut_elements

# Ids that belonged to feeds the page no longer reads, and must not come back for another one: the
# last file still holds items under them. defender_endpoint, defender_identity and defender_office
# were Tech Community boards that no longer exist, ms_ai_blog was the corporate blog, and the
# threat intelligence feed now only labels mssecurity.
RETIRED_IDS = (
    "defender_endpoint",
    "defender_identity",
    "defender_office",
    "ms_ai_blog",
    "threat_intel",
)

TERMS = "Microsoft terms of use"  # personal, non-commercial use
TERMS_URL = "https://www.microsoft.com/en-us/legal/terms-of-use"

BLOG_URL = "https://www.microsoft.com/en-us/security/blog/"
THREAT_TOPIC_URL = f"{BLOG_URL}topic/threat-intelligence/feed/"
AI_TOPIC_URL = f"{BLOG_URL}topic/ai-and-machine-learning/feed/"
# Ten posts a page. A topic is a part of the blog, so its newest 30 posts go back at least as far
# as the blog's own newest 30, and none of those can miss its label.
BLOG_PAGES = 3

# The list of a post's own headings, which the blog puts above most posts.
_CONTENTS = re.compile(r"<(aside)\b[^<>]*table-of-contents", re.IGNORECASE)

# Tags for what a post is about. Every other tag of the classifier is a product.
SUBJECTS = ("threat-intelligence", "ai-security")

# Sign-ups for events and courses. They are not news, and out of date a week later.
EVENT_TITLES = (
    r"\bask\b.*\banything\b",
    r"\bskilling\b",
    r"\bwebinars?\b",
    r"\bsign up\b",
    r"\bplan your\b",
)

# A description of this length with no full stop at its end has been cut by the feed.
AZURE_CUT = range(250, 260)

MSRC_RELEASES_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
MSRC_RELEASE_NOTE_URL = "https://msrc.microsoft.com/update-guide/releaseNote/"


# ----- Microsoft Security Blog


def _topic_entries(url: str, ctx: Context) -> list[Entry]:
    """
    The newest posts of one topic of the blog. A page that fails fails the source: with half the
    labels missing, posts would change kind from one run to the next.
    """
    entries: list[Entry] = []
    for page in range(1, BLOG_PAGES + 1):
        address = url if page == 1 else f"{url}?paged={page}"
        entries += parse_feed(ctx.fetch(address)).entries
    return entries


def _is_about_ai(article: Article) -> bool:
    # The AI topic also holds posts that mention AI once in passing, on cryptography or an IIS
    # flaw. One that is about AI says so in its title or its description.
    words = f"{article['title']} {article['summary']}"
    return bool(re.search(r"\b(?:AI|LLMs?|AOFs?|agentic)\b", words, re.IGNORECASE))


def security_blog(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """The blog, with its threat intelligence and AI posts labelled from the topic feeds."""
    entries = read_entries(source, fetched, ctx)
    threat = _topic_entries(THREAT_TOPIC_URL, ctx)
    ai_links = {entry.get("link") for entry in _topic_entries(AI_TOPIC_URL, ctx)}

    # The blog posts faster than its topic does, so a threat report can be past the third page.
    links = {entry.get("link") for entry in entries}
    older = [
        entry
        for entry in threat
        if entry.get("link") not in links
        and passes_title_filter(source, entry.get("title") or "")
    ]
    ctx.read(source, len(older))

    threat_links = {entry.get("link") for entry in threat}
    articles = []
    for entry in entries + older:
        is_threat = entry.get("link") in threat_links
        changes = (
            {"kind": "research", "category": "Threat Intelligence"} if is_threat else {}
        )
        text = cut_elements(_CONTENTS, entry_body_html(entry))
        article = entry_article(entry, source, body_html=text, **changes)
        if article is None:
            ctx.drop(source, "no_date")
            continue
        if entry.get("link") in ai_links and _is_about_ai(article):
            add_product(article, "ai-security")
        if is_threat:
            add_product(article, "threat-intelligence")
        articles.append(article)
    return articles


# ----- Microsoft Security Response Center


def _exploited_since(day: str, ctx: Context) -> dict[str, dict[str, Any]]:
    """The entries CISA added to the KEV catalogue on or after a day, by CVE id."""
    catalogue = ctx.fetch_first(*KEV_URLS)
    if catalogue.error:
        raise SourceError(f"the KEV catalogue did not answer: {catalogue.error}")
    try:
        entries = catalogue.json()["vulnerabilities"]
        rows = [row for row in entries if row.get("cveID") and row.get("dateAdded")]
        if not rows:
            raise SourceError("the KEV catalogue has changed its form")
        return {row["cveID"]: row for row in rows if row["dateAdded"] >= day}
    except (AttributeError, KeyError, TypeError) as ex:
        raise SourceError("the KEV catalogue has changed its form") from ex


def _monthly_releases(source: Source, ctx: Context) -> list[Article]:
    """
    One item for each monthly security release, from the list of releases. The list gives a title
    and a date. What a release holds is in a document of 26 MB, which is not read.
    """
    answer = ctx.fetch(MSRC_RELEASES_URL, accept="application/json")
    if answer.error:
        raise SourceError(f"the list of releases did not answer: {answer.error}")
    try:
        rows = [
            (row["ID"], row["DocumentTitle"], row["InitialReleaseDate"])
            for row in answer.json()["value"]
        ]
    except (KeyError, TypeError) as ex:
        raise SourceError("the list of releases has changed its form") from ex

    ctx.read(source, len(rows))
    articles = []
    for release_id, name, released in rows:
        # The list also holds Azure Linux notes and "Early" releases, which are not the monthly one.
        month = re.fullmatch(r"([A-Z][a-z]+ \d{4}) Security Updates", name or "")
        when = parse_when(released)
        if not month or not when:
            ctx.drop(source, "no_date" if month else "filter")
            continue
        # The list gives midnight in Redmond. The updates come out later that day, so only the date
        # is right. The date of the last change is left out: it moves every day for months.
        day = when.date() if isinstance(when, datetime) else when
        articles.append(
            build_article(
                source,
                title=f"Microsoft security updates, {month[1]}",
                link=f"{MSRC_RELEASE_NOTE_URL}{release_id}",
                published=day,
                summary=f"The monthly security release of {day.day} {day:%B %Y}. The release note "
                "lists the updates for each product family, the CVEs and the known issues.",
                category="Security updates",
            )
        )
    return articles


def _markdown_as_html(text: str) -> str:
    """An advisory's Markdown with its paragraphs as paragraphs and the marks taken off."""
    text = re.sub(r"(?m)^(?:#{1,6}|[*-])\s+", "\n", text)
    text = re.sub(r"(?m)^[ \t:|-]*--[ \t:|-]*$|^```\w*$", "", text)
    text = text.replace("**", "").replace("`", "")
    text = re.sub(
        r"\[([^\[\]]+)\]\((https?://[^)\s\[]+)\)", r'<a href="\2">\1</a>', text
    )
    return "".join(f"<p>{part}</p>" for part in re.split(r"\n\s*\n", text))


def msrc(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """
    Microsoft's own advisories, its CVEs that CISA has just listed as exploited, and the monthly
    releases. The guide publishes thousands of CVEs a month, and those that matter on a news page
    are the ones being used. The feed has an entry for each revision: an id becomes one item, dated
    by its first entry in the window and updated by its last. When that first entry is a revision,
    the flaw came out earlier, and the day CISA listed it is the nearest date to that.
    """
    opens = ctx.now - timedelta(days=source.window_days)
    exploited = _exploited_since(opens.date().isoformat(), ctx)

    revisions: dict[str, list[tuple[datetime, Entry]]] = {}
    for entry in read_entries(source, fetched, ctx):
        title = entry.get("title") or ""
        name = title.split(" ", 1)[0]
        if name.startswith("CVE-") and name not in exploited:
            ctx.drop(source, "filter")
            continue
        when = entry_dates(entry)[0]
        if not isinstance(when, datetime):  # every entry has a time with its date
            ctx.drop(source, "no_date")
        elif when < opens:
            ctx.drop(source, "window")
        else:
            revisions.setdefault(name, []).append((when, entry))

    articles = []
    for name, found in revisions.items():
        found.sort(key=lambda pair: pair[0])
        ctx.drop(source, "duplicate", len(found) - 1)
        first, latest = found[0], found[-1]
        published: datetime | date = first[0]
        text = first[1].get("summary") or ""
        if name in exploited and "<p>" not in text:
            # A later revision says what changed on the page ("Updated FAQ information"). Only the
            # first describes the flaw, in a paragraph of its own. CISA's text is the stand-in.
            text = exploited[name].get("shortDescription") or ""
            listed = parse_when(exploited[name]["dateAdded"])
            if (
                listed
                and not isinstance(listed, datetime)
                and listed < published.date()
            ):
                published = listed
        # An advisory's title in the feed can repeat its id.
        title = re.sub(r"^(\S+) \1 ", r"\1 ", latest[1].get("title") or "")
        article = entry_article(
            latest[1],
            source,
            title=title,
            published=published,
            updated=latest[0],
            text=text if name in exploited else _markdown_as_html(text),
            body_html="" if name in exploited else _markdown_as_html(text),
        )
        if article:
            articles.append(article)
    return articles + _monthly_releases(source, ctx)


# ----- Tech Community boards


def _board_posts(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """
    A board's posts, tagged by the products they name. Threat intelligence and AI are subjects: a
    product post says "threat actor" or "AI security" in its first lines without being about
    either, so on these boards they count only when the title says so.
    """
    articles = default_handler(source, fetched, ctx)
    for article in articles:
        in_title = {tag["id"] for tag in classify_products(article["title"], "")}
        article["products"] = [
            tag
            for tag in article["products"]
            if tag["id"] not in SUBJECTS or tag["id"] in in_title
        ] or [product_tag(GENERAL, 1)]
        article["tags"] = [tag["name"] for tag in article["products"]]
    return articles


def named_products_only(
    source: Source, fetched: Fetched, ctx: Context
) -> list[Article]:
    """A board that also covers Windows, SQL Server and events: only its posts on a product here."""
    articles = _board_posts(source, fetched, ctx)
    kept = [article for article in articles if names_a_product(article)]
    ctx.drop(source, "filter", len(articles) - len(kept))
    return kept


def defender_blog(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """
    The blog of the whole Defender family. A post is about Defender XDR when its title says
    "Defender" and no longer name, or when it names no product at all.
    """
    articles = _board_posts(source, fetched, ctx)
    for article in articles:
        plain_defender = re.search(r"\bDefender\b(?! for\b)", article["title"])
        if plain_defender or not names_a_product(article):
            add_product(article, "defender-xdr")
    return articles


def tech_community(
    board_id: str,
    *,
    id: str,
    name: str,
    category: str,
    product: str | None = None,
    body: bool = True,
    handler: Handler | None = None,
) -> Source:
    """A Tech Community board. Its id is in the address twice, so it is written once here."""
    return Source(
        id=id,
        name=name,
        url=f"https://techcommunity.microsoft.com/t5/s/gxcuf89792/rss/board?board.id={board_id}",
        vendor="Microsoft",
        group="Microsoft",
        kind="post",
        product=product,
        body=body,
        category=category,
        source_kind="techcommunity",
        drop_titles=EVENT_TITLES,
        board_id=board_id,
        home=f"https://techcommunity.microsoft.com/category/microsoft-security/blog/{board_id}",
        terms=TERMS,
        terms_url=TERMS_URL,
        handler=handler,
    )


# ----- Azure updates


def azure_updates(source: Source, fetched: Fetched, ctx: Context) -> list[Article]:
    """
    Azure's service updates, less two marks of the feed: a status in brackets before a title that
    already says it, and a description cut in the middle of a word at 255 characters.
    """
    articles = []
    for entry in read_entries(source, fetched, ctx):
        title = re.sub(r"^\[[^\]]*\]\s*", "", entry.get("title") or "")
        text = entry.get("summary") or ""
        if len(text) in AZURE_CUT and not re.search(r"[.!?]\s*$", text):
            text = re.sub(r"\W*\s\S*$", "...", text)
        article = entry_article(entry, source, title=title, text=text)
        if article:
            articles.append(article)
        else:
            ctx.drop(source, "no_date")
    return articles


SOURCES = (
    Source(
        id="mssecurity",
        name="Microsoft Security Blog",
        url=f"{BLOG_URL}feed/",
        vendor="Microsoft",
        group="Microsoft",
        kind="post",
        pages=BLOG_PAGES,
        # Twice the blog's own pages. The threat reports past them are the oldest items here, so a
        # cap of 30 would drop them in a busy month, which is when they are needed.
        max_entries=BLOG_PAGES * 20,
        # Posts about where an analyst firm put Microsoft on its chart.
        drop_titles=(
            r"\bnamed an? (?:\w+ )?leader\b",
            r"\b(?:magic quadrant|forrester wave|total economic impact|marketscape)\b",
            r"\bleadership compass\b",
        ),
        body=True,
        category="Security Blog",
        home=BLOG_URL,
        terms=TERMS,
        terms_url=TERMS_URL,
        handler=security_blog,
    ),
    Source(
        id="msrc",
        name="Microsoft Security Response Center",
        url="https://api.msrc.microsoft.com/update-guide/rss",
        vendor="Microsoft",
        group="Microsoft",
        kind="advisory",
        max_entries=20,
        # Chrome's CVEs, repeated for Edge, start with "Chromium" and so are not kept.
        keep_titles=(r"^ADV\d+\b", r"^CVE-\d{4}-\d+\b"),
        drop_titles=(r"^ADV990001\b",),  # the monthly notice of servicing stack updates
        body=True,
        home="https://msrc.microsoft.com/update-guide",
        terms=TERMS,
        terms_url=TERMS_URL,
        handler=msrc,
    ),
    tech_community(
        "microsoftsentinelblog",
        id="sentinel",
        name="Microsoft Sentinel",
        category="SIEM / SOAR",
        product="sentinel",
    ),
    tech_community(
        "microsoftthreatprotectionblog",
        id="defender_xdr",
        name="Microsoft Defender Blog",
        category="XDR",
        handler=defender_blog,
    ),
    tech_community(
        "microsoftdefendercloudblog",
        id="defender_cloud",
        name="Microsoft Defender for Cloud",
        category="Cloud Security",
        product="defender-cloud",
    ),
    tech_community(
        "microsoft-entra-blog",
        id="entra_blog",
        name="Microsoft Entra Blog",
        category="Identity",
        product="entra",
        body=False,
    ),
    tech_community(
        "SecurityExposureManagement",
        id="exposure_management",
        name="Microsoft Security Exposure Management Blog",
        category="Exposure Management",
        product="exposure-management",
        body=False,
    ),
    tech_community(
        "SecurityCopilotBlog",
        id="security_copilot",
        name="Microsoft Security Copilot",
        category="AI Security",
        product="security-copilot",
    ),
    tech_community(
        "microsoft-purview-blog",
        id="purview",
        name="Microsoft Purview",
        category="Data Security",
        product="purview",
    ),
    tech_community(
        "microsoft-security-blog",
        id="security_community",
        name="Microsoft Security Community Blog",
        category="Security Operations",
        body=False,
        handler=named_products_only,
    ),
    tech_community(
        "coreinfrastructureandsecurityblog",
        id="core_infra_security",
        name="Core Infrastructure & Security",
        category="Security Operations",
        handler=named_products_only,
    ),
    tech_community(
        "azurenetworksecurityblog",
        id="network_security",
        name="Azure Network Security",
        category="Network Security",
        product="azure-network-security",
    ),
    # The roadmap lists every Outlook, Teams and OneDrive change, over 1,800 of them, and only a
    # few concern this page. Copilot is left out on purpose: it is the largest category and almost
    # none of it is security. The ?filters= parameter the address advertises changes nothing, so
    # the filter has to be ours.
    Source(
        id="m365_roadmap",
        name="Microsoft 365 Roadmap",
        url="https://www.microsoft.com/releasecommunications/api/v1/m365/rss",
        vendor="Microsoft",
        group="Microsoft",
        kind="change",
        max_entries=30,
        # The roadmap's own names, which are not always the product's: Defender for Identity is
        # under "Microsoft 365 Defender". Sentinel is not on the roadmap.
        include_categories=(
            "Microsoft 365 Defender",
            "Microsoft Defender",
            "Microsoft Defender for Office 365",
            "Microsoft Purview",
            "Microsoft Information Protection",
            "Microsoft Entra",
            "Microsoft Intune",
        ),
        body=True,
        category="Roadmap",
        home="https://www.microsoft.com/en-us/microsoft-365/roadmap",
        terms=TERMS,
        terms_url=TERMS_URL,
    ),
    Source(
        id="azure_updates",
        name="Azure Service Updates",
        url="https://www.microsoft.com/releasecommunications/api/v2/azure/rss",
        vendor="Microsoft",
        group="Microsoft",
        kind="change",
        # Names the service uses, checked against it: Key Vault has no "Azure" in front, and there is
        # none for Entra ID. Sentinel and Defender for Cloud are real and rare. "Retirements" is
        # any Azure service going away, which an engineer has to plan for.
        include_categories=(
            "Security",
            "Compliance",
            "Microsoft Defender for Cloud",
            "Microsoft Sentinel",
            "Azure Firewall",
            "Web Application Firewall",
            "Azure DDoS Protection",
            "Azure Bastion",
            "Azure Private Link",
            "Key Vault",
            "Retirements",
        ),
        body=True,
        category="Service Updates",
        home="https://azure.microsoft.com/en-us/updates",
        terms=TERMS,
        terms_url=TERMS_URL,
        handler=azure_updates,
    ),
    # The only source with a sign-in. With no token it reports "skipped" and the page is built
    # from the public feeds.
    Source(
        id="message_center",
        name="Microsoft 365 Message Center",
        url=GRAPH_MESSAGE_CENTER_URL,
        vendor="Microsoft",
        group="Microsoft",
        kind="change",
        product="message-center",
        max_entries=40,
        include_categories=(
            "Microsoft Defender XDR",
            "Microsoft 365 Defender",
            "Microsoft Defender for Endpoint",
            "Microsoft Defender for Office 365",
            "Microsoft Defender for Identity",
            "Microsoft Defender for Cloud Apps",
            "Microsoft Sentinel",
            "Microsoft Purview",
            "Microsoft Entra",
            "Microsoft Intune",
        ),
        body=True,
        category="Service Announcements",
        source_kind="graph",
        home="https://admin.microsoft.com/#/MessageCenter",
        terms=TERMS,
        terms_url=TERMS_URL,
        handler=message_center,
    ),
)

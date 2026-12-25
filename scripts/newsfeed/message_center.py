"""The Microsoft 365 Message Center, over Microsoft Graph: the one source that needs a sign-in."""

import json
import os
import re
import subprocess  # nosec B404
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from newsfeed.classify import PRODUCTS, classify_products
from newsfeed.context import Context
from newsfeed.feeds import passes_category_filter
from newsfeed.http import TIMEOUT_SECONDS as FEED_TIMEOUT_SECONDS
from newsfeed.http import Fetched
from newsfeed.model import Article, Source, SourceError, SourceSkipped
from newsfeed.text import clean_html, extract_links, truncate

# Microsoft Graph, for the Message Center. It is the one source with no feed of
# any kind: no RSS, no Atom, no anonymous endpoint. Everything else here is a
# public feed that needs no credentials at all.
GRAPH_MESSAGE_CENTER_URL = (
    "https://graph.microsoft.com/v1.0/admin/serviceAnnouncement/messages"
)
GRAPH_RESOURCE = "https://graph.microsoft.com"
GRAPH_SCOPE = f"{GRAPH_RESOURCE}/.default"
GRAPH_PAGE_SIZE = 100

# Message Center posts are only readable in the admin centre, by someone with
# admin access to the tenant they were published to. There is no public
# permalink, so this link is a pointer for the maintainer rather than something
# a general reader can follow.
MESSAGE_CENTER_LINK = "https://admin.microsoft.com/#/MessageCenter/:/messages/"

# Message Center gets a longer cap because it is the only source whose link does
# not work for a reader: an admin centre permalink needs tenant admin access. If
# its body is cut short the rest is unreachable, whereas every RSS article keeps
# a working link to its full text.
MAX_MESSAGE_BODY_LENGTH = 6000

# An updated post starts with a notice about its dates, then a heading in square brackets. The
# summary starts below both.
_NOTICE = re.compile(
    r"^(?:\(?Updated [A-Z][a-z]+ \d{1,2}, \d{4}[^\[]{0,400})?\[(?:What and why|Introduction)[:\]\s]*",
    re.IGNORECASE,
)

# The audience GitHub must mint its OIDC token for. It has to match the audience
# on the federated identity credential in terraform/main.tf.
ENTRA_TOKEN_AUDIENCE = "api://AzureADTokenExchange"


def http_json(
    url: str,
    *,
    data: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
) -> dict:
    """A small JSON HTTP helper, so the Graph path needs no extra dependency."""
    request = urllib.request.Request(  # nosec B310
        url,
        data=data,
        headers=headers or {},
        method="POST" if data else "GET",
    )

    if not url.lower().startswith("https://"):
        raise ValueError(f"Refusing to call a non-HTTPS URL: {url}")

    with urllib.request.urlopen(  # nosec B310
        request, timeout=FEED_TIMEOUT_SECONDS
    ) as response:
        return json.load(response)


def github_oidc_token() -> Optional[str]:
    """The GitHub Actions OIDC token, when running inside Actions."""
    request_url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    request_token = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")

    if not request_url or not request_token:
        return None

    url = f"{request_url}&audience={urllib.parse.quote(ENTRA_TOKEN_AUDIENCE)}"

    payload = http_json(url, headers={"Authorization": f"Bearer {request_token}"})
    return payload.get("value")


def entra_token_from_github_oidc() -> Optional[str]:
    """
    Exchange the GitHub OIDC token for a Graph token, the client credentials
    flow with a client assertion. No client secret is involved: the assertion IS
    the credential, and it is minted per job and expires in minutes.
    """
    client_id = os.environ.get("MESSAGE_CENTER_CLIENT_ID")
    tenant_id = os.environ.get("MESSAGE_CENTER_TENANT_ID")

    if not client_id or not tenant_id:
        return None

    assertion = github_oidc_token()
    if not assertion:
        return None

    body = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "scope": GRAPH_SCOPE,
            "grant_type": "client_credentials",
            "client_assertion_type": (
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            ),
            "client_assertion": assertion,
        }
    ).encode()

    payload = http_json(
        f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    return payload.get("access_token")


def entra_token_from_azure_cli() -> Optional[str]:
    """
    Local development fallback: borrow the signed-in user's Graph token from the
    Azure CLI, so `just feeds` works on a laptop after `az login` without any
    app registration involvement.
    """
    try:
        result = subprocess.run(  # nosec B603 B607
            [
                "az",
                "account",
                "get-access-token",
                "--resource",
                GRAPH_RESOURCE,
                "--output",
                "json",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None

    if result.returncode != 0:
        return None

    try:
        return json.loads(result.stdout).get("accessToken")
    except json.JSONDecodeError:
        return None


def graph_access_token() -> Optional[str]:
    """
    A Graph token, by whichever route is available. Returns None rather than
    raising: the Message Center is one source among many, so losing it should
    cost the site that section, not the whole run.
    """
    explicit = os.environ.get("MESSAGE_CENTER_ACCESS_TOKEN")
    if explicit:
        print("  Using MESSAGE_CENTER_ACCESS_TOKEN from the environment")
        return explicit

    try:
        federated = entra_token_from_github_oidc()
        if federated:
            print("  Authenticated by GitHub Actions federated identity")
            return federated
    except (urllib.error.URLError, ValueError, KeyError) as ex:
        print(f"  Federated identity exchange failed: {ex}")

    cli = entra_token_from_azure_cli()
    if cli:
        print("  Authenticated by the Azure CLI (local development)")
        return cli

    return None


def parse_graph_datetime(value: str) -> str:
    """
    Graph timestamps to the isoformat the rest of the pipeline expects, or an
    empty string for one that cannot be read. Graph emits up to seven
    fractional-second digits, which fromisoformat rejects (it accepts three or
    six), so they are trimmed before parsing.
    """
    text = (value or "").strip().replace("Z", "+00:00")
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)

    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return ""

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.isoformat()


def normalize_message(message: dict, source: Source) -> Optional[dict]:
    """Turn one Graph serviceAnnouncement message into an article."""
    message_id = (message.get("id") or "").strip()
    title = clean_html(message.get("title") or "Untitled")

    if not message_id:
        return None

    body = (message.get("body") or {}).get("content") or ""
    summary_raw = clean_html(body)
    services = [service for service in (message.get("services") or []) if service]

    published = parse_graph_datetime(
        message.get("lastModifiedDateTime") or message.get("startDateTime") or ""
    )

    # The services a post applies to are the strongest classification signal it
    # carries, so they are fed to the classifier alongside the body text. The
    # Message Center marker is then prepended by hand: it is a fact about where
    # the post came from, not something to infer from its wording.
    products = classify_products(title, f"{summary_raw} {' '.join(services)}")
    products = [
        {
            "id": "message-center",
            "name": PRODUCTS["message-center"]["name"],
            "score": 10,
        }
    ] + [product for product in products if product["id"] != "general-security"]

    return {
        "title": title,
        "link": f"{MESSAGE_CENTER_LINK}{message_id}",
        "published": published,
        "summary": truncate(_NOTICE.sub("", summary_raw)),
        "author": source.default_author,
        "source": source.name,
        "source_id": source.id,
        "source_group": source.group,
        "source_kind": source.source_kind,
        "vendor": source.vendor,
        "source_category": source.category,
        "board_id": source.board_id,
        "message_id": message_id,
        "services": services,
        # The whole post as plain text, so the site can show it inline rather
        # than sending readers to an admin centre they cannot open.
        "body": truncate(summary_raw, MAX_MESSAGE_BODY_LENGTH),
        "links": extract_links(body),
        "products": products,
        "tags": [product["name"] for product in products],
    }


def fetch_message_center(source: Source, ctx: Context) -> List[dict]:
    """
    Message Center, over Graph. Unlike every other source this one is
    authenticated and tenant scoped, so it is also the only one that can fail
    for reasons that have nothing to do with the network.
    """
    print(f"Fetching: {source.name}")

    token = graph_access_token()
    if not token:
        print("  No Graph token available, skipping the Message Center.")
        print("  Locally: az login. In Actions: set the MESSAGE_CENTER_* variables.")
        raise SourceSkipped("no credentials for Microsoft Graph")

    since = (datetime.now(timezone.utc) - timedelta(days=source.window_days)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )

    query = urllib.parse.urlencode(
        {
            "$filter": f"lastModifiedDateTime ge {since}",
            "$top": str(GRAPH_PAGE_SIZE),
            "$orderby": "lastModifiedDateTime desc",
        }
    )

    try:
        payload = http_json(
            f"{source.url}?{query}",
            headers={"Authorization": f"Bearer {token}"},
        )
    except urllib.error.HTTPError as ex:
        detail = (
            "forbidden: has ServiceMessage.Read.All been consented?"
            if ex.code == 403
            else ex.reason
        )
        print(f"  Error fetching {source.name}: HTTP {ex.code} ({detail})")
        raise SourceError(f"HTTP {ex.code} from Microsoft Graph") from ex
    except (urllib.error.URLError, ValueError) as ex:
        print(f"  Error fetching {source.name}: {ex}")
        raise SourceError("no answer from Microsoft Graph") from ex

    messages = payload.get("value") or []
    articles = []
    filtered_out = 0

    for message in messages:
        if not passes_category_filter(source, message.get("services") or []):
            filtered_out += 1
            continue

        article = normalize_message(message, source)
        if article:
            articles.append(article)

        if len(articles) >= source.max_entries:
            break

    print(f"  Found {len(articles)} articles")
    print(f"  Message Center returned {len(messages)} raw messages")
    if filtered_out:
        print(f"  Filtered out {filtered_out} messages by service")

    ctx.read(source, len(messages))
    ctx.drop(source, "filter", filtered_out)
    return articles


def message_center(source: Source, _fetched: Fetched, ctx: Context) -> list[Article]:
    """The handler. Nothing is downloaded before it runs: the request above is signed in."""
    articles = []
    for article in fetch_message_center(source, ctx):
        if article["published"]:
            articles.append(article | {"kind": source.kind})
        else:
            ctx.drop(source, "no_date")
    return articles

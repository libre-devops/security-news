"""The one place the pipeline downloads a public address from."""

import json
import os
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import Future
from dataclasses import dataclass
from http.client import HTTPException, HTTPMessage
from typing import IO, Any
from urllib.parse import urlsplit

from newsfeed.model import SourceError, is_https

# Names the site and nobody else, so a publisher can see who is reading and where to look.
USER_AGENT = "security-news feed reader (+https://security.libredevops.org)"

TIMEOUT_SECONDS = 20  # for the connection and for each read
MAX_SECONDS = (
    60  # for the whole answer: a slow drip resets the timeout above on every read
)
MAX_BYTES = 10 * 1024 * 1024  # the largest feed read today is 3.5 MB
CHUNK_BYTES = 64 * 1024

# GitHub allows 60 requests an hour from one address without a token, and the runners of GitHub
# Actions share theirs. A run there has a token. It goes to this host and to no other.
GITHUB_API_HOST = "api.github.com"


@dataclass(frozen=True)
class Fetched:
    """The answer to one request. A failure is an answer with an error, never an exception."""

    url: str  # what was asked for
    final_url: str = ""  # where the answer came from, after any redirect
    status: int | None = None
    body: bytes = b""
    content_type: str = ""
    error: str = ""  # a few words, fit for the page

    @property
    def ok(self) -> bool:
        """Whether there is a body to read."""
        return not self.error

    def text(self) -> str:
        """The body as text. A byte that is not UTF-8 becomes the replacement character."""
        return self.body.decode("utf-8-sig", errors="replace")

    def json(self) -> Any:
        """The body as JSON. Raises SourceError when it is something else, or there is none."""
        if self.error:
            raise SourceError(self.error)
        try:
            return json.loads(self.text())
        except (ValueError, RecursionError) as ex:  # the second is a million brackets
            raise SourceError("the answer is not JSON") from ex


class RefusedRedirect(urllib.error.URLError):
    """A redirect to an address that is not https."""


class HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only when it stays on https."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        """Refuse before the request is sent."""
        if not is_https(newurl):
            fp.close()
            raise RefusedRedirect("redirected to an address that is not https")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(HttpsOnlyRedirects)


def _failure(ex: Exception) -> str:
    """A failure in our own words: the exception's text can quote the server's."""
    reason = getattr(ex, "reason", ex)
    if isinstance(ex, RefusedRedirect):
        return str(ex.reason)
    if isinstance(ex, TimeoutError) or isinstance(reason, TimeoutError):
        return "timed out"
    if isinstance(ex, HTTPException):
        return f"the answer broke off ({type(ex).__name__})"
    return f"could not connect ({type(reason).__name__})"


def _download(
    url: str,
    *,
    max_bytes: int,
    timeout: float,
    accept: str | None,
) -> Fetched:
    headers = {"User-Agent": USER_AGENT, "Accept": accept or "*/*"}
    request = urllib.request.Request(url, headers=headers)  # noqa: S310  # nosec B310
    token = os.environ.get("GITHUB_TOKEN")
    if token and urlsplit(url).hostname == GITHUB_API_HOST:
        # "Unredirected": urllib does not repeat it to the place a redirect names.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    give_up_at = time.monotonic() + MAX_SECONDS
    status: int | None = None
    try:
        with _opener.open(request, timeout=timeout) as response:
            status = response.status
            chunks: list[bytes] = []
            size = 0
            while chunk := response.read1(CHUNK_BYTES):
                size += len(chunk)
                if size > max_bytes:
                    return Fetched(
                        url,
                        response.url,
                        status,
                        error=f"the answer is over {max_bytes:,} bytes",
                    )
                if time.monotonic() > give_up_at:
                    return Fetched(url, response.url, status, error="timed out")
                chunks.append(chunk)
            missing = getattr(response, "length", 0)  # promised and never sent
            if missing:
                return Fetched(url, response.url, status, error="the answer broke off")
            return Fetched(
                url,
                response.url,
                status,
                b"".join(chunks),
                response.headers.get("Content-Type", ""),
            )
    except urllib.error.HTTPError as ex:
        with ex:  # it is also the open response
            return Fetched(url, ex.url, ex.code, error=f"HTTP {ex.code}")
    except (OSError, HTTPException, ValueError) as ex:
        return Fetched(url, status=status, error=_failure(ex))


def fetch(
    url: str,
    *,
    max_bytes: int = MAX_BYTES,
    timeout: float = TIMEOUT_SECONDS,
    accept: str | None = None,
) -> Fetched:
    """Download one https address, reading no more than max_bytes of it."""
    if not is_https(url):
        return Fetched(url, error="refused: not an https address")
    answer: Future[Fetched] = Future()

    def download() -> None:
        try:
            answer.set_result(
                _download(url, max_bytes=max_bytes, timeout=timeout, accept=accept)
            )
        except Exception as ex:
            answer.set_exception(ex)

    # In a thread of its own, because headers sent a byte at a time never reach the check in the
    # loop above. A thread left behind is a daemon, so it cannot keep the run open.
    threading.Thread(target=download, daemon=True).start()
    try:
        return answer.result(MAX_SECONDS + timeout)
    except TimeoutError:
        return Fetched(url, error="timed out")

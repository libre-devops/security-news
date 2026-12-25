"""What every source in one run shares: the time, the previous file and the downloads."""

from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import Future
from datetime import datetime
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

from newsfeed import http
from newsfeed.http import Fetched
from newsfeed.model import DROP_REASONS, Article, Source, SourceResult


class Context:
    """Handed to every handler as ctx."""

    def __init__(
        self,
        now: datetime,
        previous: dict[str, Any] | None = None,
        fetcher: Callable[..., Fetched] = http.fetch,
    ) -> None:
        self.now = now  # one timestamp for the whole run, UTC, to the second
        self.previous = previous or {}  # the whole of the last feeds.json
        self.previous_by_link: dict[str, Article] = {}
        self.previous_by_source: dict[str, list[Article]] = defaultdict(list)
        for article in self.previous.get("articles") or []:
            self.previous_by_link.setdefault(article.get("link", ""), article)
            self.previous_by_source[article.get("source_id", "")].append(article)
        self.results: dict[str, SourceResult] = defaultdict(SourceResult)

        self._fetcher = fetcher
        self._lock = Lock()
        self._answers: dict[tuple[str, str | None], Future[Fetched]] = {}
        self._hosts: dict[str | None, Lock] = defaultdict(Lock)

    def fetch(
        self,
        url: str,
        *,
        max_bytes: int = http.MAX_BYTES,
        timeout: float = http.TIMEOUT_SECONDS,
        accept: str | None = None,
    ) -> Fetched:
        """
        http.fetch, once per address in a run: a second caller waits for the first one's answer.
        One request at a time goes to any host, so ten boards on one site do not arrive together.
        """
        key = (url, accept)
        with self._lock:
            first = key not in self._answers
            answer = self._answers.setdefault(key, Future())
            host = self._hosts[urlsplit(url).hostname]
        if first:
            try:
                with host:
                    fetched = self._fetcher(
                        url, max_bytes=max_bytes, timeout=timeout, accept=accept
                    )
                answer.set_result(fetched)
            except BaseException as ex:
                answer.set_exception(ex)
                raise
        return answer.result()

    def fetch_first(self, *urls: str) -> Fetched:
        """The first good answer from addresses that hold the same file, or the first failure."""
        answers = []
        for url in urls:
            answers.append(self.fetch(url))
            if answers[-1].ok:
                return answers[-1]
        return answers[0]

    def read(self, source: Source, count: int) -> None:
        """Count entries the source gave, before anything is dropped."""
        self.results[source.id].read += count

    def drop(self, source: Source, reason: str, count: int = 1) -> None:
        """Count entries a handler left out. The reason is one of model.DROP_REASONS."""
        if reason not in DROP_REASONS:
            raise ValueError(f"not a drop reason: {reason}")
        self.results[source.id].dropped[reason] += count

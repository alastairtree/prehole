"""What happens in a proxy, as data. The engine publishes; logs, stats and the UI subscribe."""

from __future__ import annotations

import contextlib
import itertools
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol

_ids = itertools.count(1)


class Verdict(StrEnum):
    FORWARDED = "forwarded"
    DENIED = "denied"  # by the profile's policy
    UNAUTHORIZED = "unauthorized"  # wrong or missing local credentials
    SIGN_IN = "sign-in"  # prehole has no valid token for the backend
    ERROR = "error"  # the backend could not be reached, or broke off


@dataclass
class Body:
    """A captured body: the first `limit` bytes, as sent (still compressed if it was)."""

    limit: int
    data: bytearray = field(default_factory=bytearray)
    size: int = 0  # the real size

    def feed(self, chunk: bytes) -> None:
        self.size += len(chunk)
        room = self.limit - len(self.data)
        if room > 0:
            self.data += chunk[:room]

    @property
    def truncated(self) -> bool:
        return self.size > len(self.data)


HeaderList = list[tuple[str, str]]


@dataclass
class Exchange:
    """One request and its response (or one websocket), updated in place while it runs.

    Headers are what the *client* sent and received. Credentials in them are already masked.
    """

    profile: str  # slug
    method: str  # "WS" for a websocket
    target: str  # path and query, as sent by the client
    client: str = ""  # address
    user: str = ""  # the local user name, once checked
    http_version: str = "1.1"
    id: int = field(default_factory=lambda: next(_ids))
    started_at: float = field(default_factory=time.time)
    request_headers: HeaderList = field(default_factory=list)
    request_body: Body = field(default_factory=lambda: Body(65536))
    backend_url: str = ""  # where it was sent
    status: int | None = None
    reason: str = ""
    response_headers: HeaderList = field(default_factory=list)
    response_body: Body = field(default_factory=lambda: Body(65536))
    verdict: Verdict = Verdict.FORWARDED
    note: str = ""  # why it was denied, or what went wrong
    retried: bool = False  # sent again with a fresh token after a 401
    first_byte_ms: float | None = None
    duration_ms: float | None = None  # None: still running
    messages_in: int = 0  # websocket messages from / to the client
    messages_out: int = 0

    @property
    def path(self) -> str:
        return self.target.partition("?")[0]

    @property
    def done(self) -> bool:
        return self.duration_ms is not None

    @property
    def ok(self) -> bool:
        return self.verdict is Verdict.FORWARDED and (self.status or 0) < 400


class EventKind(StrEnum):
    STARTED = "started"  # exchange: request headers are in
    RESPONDED = "responded"  # exchange: response headers are in (or the websocket is open)
    FINISHED = "finished"  # exchange: done
    PROXY = "proxy"  # a proxy started, stopped, failed or was reconfigured
    TOKEN = "token"  # noqa: S105 - a token was obtained, refreshed or lost


@dataclass(frozen=True)
class Event:
    kind: EventKind
    profile: str
    exchange: Exchange | None = None
    message: str = ""


class Subscriber(Protocol):
    def __call__(self, event: Event, /) -> None: ...


class Bus:
    """Calls every subscriber in order, on the event loop. A broken one never breaks a proxy."""

    def __init__(self) -> None:
        self._subscribers: list[Subscriber] = []

    def subscribe(self, subscriber: Subscriber) -> Callable[[], None]:
        self._subscribers.append(subscriber)

        def unsubscribe() -> None:
            with contextlib.suppress(ValueError):
                self._subscribers.remove(subscriber)

        return unsubscribe

    def publish(self, event: Event) -> None:
        for subscriber in tuple(self._subscribers):
            with contextlib.suppress(Exception):
                subscriber(event)

"""One exchange as it runs: what the handlers share, and the masked capture of it."""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable

from multidict import CIMultiDict, CIMultiDictProxy

from ..profile import Profile
from ..secrets import Secrets
from .budget import HEAD
from .events import Body, Event, EventKind, Exchange, Verdict
from .headers import capture, mask_text
from .policy import PolicyEngine
from .rewrite import Decoder, Masker
from .wire import clean


class Config:
    """The settings a request is handled with. Replaced whole on reconfigure, never changed."""

    def __init__(self, profile: Profile, secrets: Secrets, policy: PolicyEngine) -> None:
        self.profile = profile
        self.secrets = secrets
        self.policy = policy

    def known_secrets(self) -> list[str]:
        secrets = self.secrets
        found = [
            *secrets.values.values(),
            secrets.local_password,
            secrets.local_key,
            secrets.client_secret,
        ]
        if token := secrets.token:
            found += [token.access_token, token.refresh_token, token.id_token]
        return found

    def secret_headers(self) -> list[str]:
        """Names of the headers that carry something private."""
        names = [name for name, value in self.profile.headers.set.items() if "{" in value]
        if self.profile.local_auth.mode == "header":
            names.append(self.profile.local_auth.header)
        return names


class Capture:
    """Feeds a `Body`, blanking credentials first, also ones split across chunks."""

    def __init__(self, body: Body, secrets: list[str]) -> None:
        self.body = body
        masker = Masker(secrets)
        self._stream = masker.stream() if masker else None
        self._decoder: Decoder | None = None
        self._blind = False  # cannot be read, so cannot be checked: keep only the size

    def decode(self, encoding: str) -> bool:
        """Keep a compressed body decoded, so a credential cannot hide in it.

        True if so, and its Content-Encoding no longer describes what is captured.
        """
        if self._stream is None or encoding.strip().lower() in ("", "identity"):
            return False
        self._decoder = Decoder.for_encoding(encoding)
        self._blind = self._decoder is None
        self.body.decoded = not self._blind
        return not self._blind

    def feed(self, chunk: bytes) -> None:
        if self._stream is None:
            self.body.feed(chunk)
            return
        self.body.size += len(chunk)
        if self._blind:
            self.body.cut = True
        if self.body.cut:  # enough: do not decompress or mask for nothing
            return
        if self._decoder is None:
            self.body.keep(self._stream.feed(chunk))
            return
        try:
            for piece in self._decoder.pieces(chunk):
                self.body.keep(self._stream.feed(piece))
                if self.body.cut:
                    return
        except ValueError:
            self._blind = True
            self.body.cut = True

    def flush(self) -> None:
        if self._stream is not None and not self.body.cut:
            self.body.keep(self._stream.flush())


class Retention:
    """Bounds the memory that the bodies of one proxy's finished exchanges hold.

    The first `each` bytes of a body count here; what is beyond counts against the body's budget,
    which all proxies share, and is cut there when room is wanted.
    """

    def __init__(self, each: int = HEAD, total: int = 32 * 1024 * 1024, count: int = 1000):
        self._each = each
        self._total = total
        self._count = count
        self._kept: deque[tuple[Exchange, int]] = deque()
        self.held = 0

    def keep(self, exchange: Exchange) -> None:
        """Call once the logs have had the exchange: they hold on to the whole bodies."""
        bodies = (exchange.request_body, exchange.response_body)
        for body in bodies:
            if body.budget is None:
                body.cut_to(self._each)
            else:
                body.budget.settle(body)
        size = sum(min(len(body.data), self._each) for body in bodies)
        if not size:
            return
        self._kept.append((exchange, size))
        self.held += size
        while self.held > self._total or len(self._kept) > self._count:
            oldest, size = self._kept.popleft()
            oldest.request_body.cut_to(0)
            oldest.response_body.cut_to(0)
            self.held -= size


class Tracked:
    """An `Exchange` and the ways it moves on. Finishes exactly once."""

    def __init__(
        self,
        exchange: Exchange,
        publish: Callable[[Event], None],
        secrets: list[str],
        secret_headers: list[str],
    ) -> None:
        self.ex = exchange
        self._publish = publish
        self.secrets = secrets  # everything to blank out, growing as credentials are added
        self.secret_headers = secret_headers
        self._started = time.monotonic()
        self.request = Capture(exchange.request_body, secrets)
        self.response = Capture(exchange.response_body, secrets)

    def add_secrets(self, secrets: list[str]) -> None:
        self.secrets += [s for s in secrets if len(s) >= 4 and s not in self.secrets]
        self.response = Capture(self.ex.response_body, self.secrets)

    def emit(self, kind: EventKind) -> None:
        self._publish(Event(kind, self.ex.profile, exchange=self.ex))

    def note(self, note: str, verdict: Verdict | None = None) -> None:
        self.ex.note = mask_text(note, self.secrets)
        if verdict is not None:
            self.ex.verdict = verdict

    def responded(
        self, status: int, reason: str, headers: CIMultiDictProxy[str] | CIMultiDict[str]
    ) -> None:
        self.ex.status = status
        self.ex.reason = clean(mask_text(reason, self.secrets))
        self.ex.response_headers = capture(headers, self.secrets, self.secret_headers)
        if self.response.decode(", ".join(headers.getall("Content-Encoding", []))):
            self.ex.response_headers = [
                (name, value)
                for name, value in self.ex.response_headers
                if name.lower() != "content-encoding"
            ]
        self.ex.first_byte_ms = (time.monotonic() - self._started) * 1000
        self.emit(EventKind.RESPONDED)

    def finish(self) -> None:
        if self.ex.done:
            return
        self.request.flush()
        self.response.flush()
        self.ex.duration_ms = (time.monotonic() - self._started) * 1000
        self.emit(EventKind.FINISHED)

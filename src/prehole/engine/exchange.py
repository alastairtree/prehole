"""One exchange as it runs: what the handlers share, and the masked capture of it."""

from __future__ import annotations

import time
from collections.abc import Callable

from multidict import CIMultiDict, CIMultiDictProxy

from ..profile import Profile
from ..secrets import Secrets
from .events import Body, Event, EventKind, Exchange, Verdict
from .headers import capture, mask_text
from .policy import PolicyEngine
from .rewrite import Masker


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

    def feed(self, chunk: bytes) -> None:
        if self._stream is None:
            self.body.feed(chunk)
        else:
            self.body.size += len(chunk)
            self._keep(self._stream.feed(chunk))

    def flush(self) -> None:
        if self._stream is not None:
            self._keep(self._stream.flush())

    def _keep(self, data: bytes) -> None:
        room = self.body.limit - len(self.body.data)
        if room > 0:
            self.body.data += data[:room]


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
        self.ex.reason = reason
        self.ex.response_headers = capture(headers, self.secrets, self.secret_headers)
        self.ex.first_byte_ms = (time.monotonic() - self._started) * 1000
        self.emit(EventKind.RESPONDED)

    def finish(self) -> None:
        if self.ex.done:
            return
        self.request.flush()
        self.response.flush()
        self.ex.duration_ms = (time.monotonic() - self._started) * 1000
        self.emit(EventKind.FINISHED)

"""What a tunnel asks a person, and how it says where it stands."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum


class TunnelState(StrEnum):
    CONNECTING = "connecting"
    OPEN = "open"
    BROKEN = "broken"  # it will try again by itself
    NEEDS_YOU = "needs_you"  # it will not, until a person does something
    CLOSED = "closed"


class Need(StrEnum):
    NOTHING = ""
    HOST_KEY = "host_key"  # an unknown host key to accept
    CHANGED_KEY = "changed_key"  # refused until the person mends known_hosts
    PASSWORD = "password"  # noqa: S105
    PASSPHRASE = "passphrase"  # noqa: S105
    PROMPT = "prompt"  # keyboard-interactive, such as a one-time code
    SIGN_IN = "sign_in"  # nothing that was offered was accepted
    SETUP = "setup"  # a key file or ssh config that cannot be read


@dataclass(frozen=True)
class TunnelStatus:
    state: TunnelState
    via: str
    host: str  # the far machine's name, for short mentions
    since: float = field(default_factory=time.time)
    detail: str = ""  # a plain sentence; never holds a secret
    latency_ms: float | None = None
    need: Need = Need.NOTHING


class Kind(StrEnum):
    HOST_KEY = "host_key"
    PASSWORD = "password"  # noqa: S105
    PASSPHRASE = "passphrase"  # noqa: S105
    PROMPT = "prompt"


@dataclass(frozen=True)
class Question:
    """One thing to ask. Text in it can come from the server: draw it as plain text."""

    kind: Kind
    host: str  # user@host:port, the machine that wants it
    text: str  # what to ask, ready to show; a server's may have several lines
    profile: str = ""  # the slug it is for
    key_type: str = ""  # host_key: ssh-ed25519 and so on
    fingerprint: str = ""  # host_key: SHA256:..., as ssh prints it
    echo: bool = False  # prompt: the answer may be shown while typed
    wrong: bool = False  # the previous answer was not accepted
    can_remember: bool = False  # the answer may be saved in the profile's secrets
    remembered: bool = False  # "keep" was chosen the last time: start with it chosen


@dataclass(frozen=True)
class Answer:
    value: str = field(default="", repr=False)  # host_key: "yes" accepts
    remember: bool = False  # save it in the profile's secrets once it has worked


Asker = Callable[[Question], Awaitable[Answer | None]]

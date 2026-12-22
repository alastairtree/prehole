"""The seam between the engine and whatever signs requests to a backend."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol


class SignInRequired(Exception):
    """There is no usable credential, and getting one needs a person (or a config fix)."""


class AuthState(StrEnum):
    NONE = "none"  # nothing to manage
    READY = "ready"
    REFRESHING = "refreshing"
    SIGN_IN = "sign-in"  # needs `prehole login`


@dataclass(frozen=True)
class AuthStatus:
    state: AuthState
    detail: str = ""  # one line for people
    obtained_at: float | None = None  # the current access token
    expires_at: float | None = None
    signed_in_at: float | None = None
    refresh_expires_at: float | None = None
    user: str = ""  # who the token belongs to, when it says


class Authenticator(Protocol):
    async def start(self) -> None:
        """Begin background work (keeping a token fresh). Must return quickly and never raise."""
        ...

    async def close(self) -> None: ...

    async def headers(self) -> dict[str, str]:
        """Headers that sign a request. Refreshes first if needed. Raises SignInRequired."""
        ...

    async def rejected(self, used: dict[str, str]) -> bool:
        """The backend answered 401 to a request signed with `used`. True: try once more."""
        ...

    def credentials(self) -> list[str]:
        """The secret strings to mask if a response echoes them."""
        ...

    def status(self) -> AuthStatus: ...


class NoAuth:
    """For profiles without managed sign-in."""

    async def start(self) -> None: ...

    async def close(self) -> None: ...

    async def headers(self) -> dict[str, str]:
        return {}

    async def rejected(self, used: dict[str, str]) -> bool:
        return False

    def credentials(self) -> list[str]:
        return []

    def status(self) -> AuthStatus:
        return AuthStatus(AuthState.NONE)

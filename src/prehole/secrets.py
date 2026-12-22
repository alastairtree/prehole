"""The private half of a profile: `~/.prehole/secrets/<slug>.json`, readable by its owner only."""

from __future__ import annotations

import secrets as _secrets
import time

from pydantic import BaseModel, ConfigDict, Field

_WORDS = [
    "badger",
    "burrow",
    "clay",
    "cobble",
    "crater",
    "delve",
    "ditch",
    "ember",
    "flint",
    "gopher",
    "gravel",
    "grotto",
    "hollow",
    "loam",
    "marl",
    "mole",
    "nook",
    "onyx",
    "quarry",
    "quartz",
    "rabbit",
    "shaft",
    "shale",
    "silt",
    "spade",
    "tunnel",
    "vole",
    "warren",
]


class Token(BaseModel):
    """What the identity provider gave us. Times are unix timestamps."""

    model_config = ConfigDict(extra="ignore")

    access_token: str = Field(repr=False)
    refresh_token: str = Field(default="", repr=False)
    id_token: str = Field(default="", repr=False)
    token_type: str = "Bearer"  # noqa: S105
    scope: str = ""
    obtained_at: float = Field(default_factory=time.time)  # this access token
    signed_in_at: float = Field(default_factory=time.time)  # the login it descends from
    expires_at: float | None = None  # None: the provider did not say
    refresh_expires_at: float | None = None

    def expired(self, now: float | None = None, leeway: float = 0) -> bool:
        return self.expires_at is not None and (now or time.time()) + leeway >= self.expires_at

    def refreshable(self, now: float | None = None) -> bool:
        if not self.refresh_token:
            return False
        return self.refresh_expires_at is None or (now or time.time()) < self.refresh_expires_at


class Secrets(BaseModel):
    model_config = ConfigDict(extra="ignore", validate_assignment=True)

    local_user: str = ""
    local_password: str = Field(default="", repr=False)
    local_key: str = Field(default="", repr=False)  # local_auth.mode = "header"
    client_secret: str = Field(default="", repr=False)  # of a confidential OAuth client
    values: dict[str, str] = Field(default_factory=dict, repr=False)  # {secret:NAME}
    token: Token | None = None

    @classmethod
    def generate(cls) -> Secrets:
        """Fresh local credentials: a username you can read, a password you need not."""
        user = f"{_secrets.choice(_WORDS)}-{_secrets.choice(_WORDS)}"
        return cls(
            local_user=user,
            local_password=_secrets.token_urlsafe(24),
            local_key=_secrets.token_urlsafe(32),
        )

"""The profile: everything about one backend that is safe to share. Secrets live elsewhere.

A profile is one TOML file, `~/.prehole/profiles/<slug>.toml`. Values that must stay private are
referenced as `{secret:NAME}` (or `{env:NAME}`) and resolved when a request is made.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationInfo,
    field_validator,
    model_validator,
)

from prehole.via import parse_jumps, parse_via

SCHEMA_VERSION = 1

#: The browser login comes back to this port. P-R-E-H on a phone keypad. (Read it upside down.)
DEFAULT_LOGIN_PORT = 7734
#: New profiles get the first free port from here up.
FIRST_PROXY_PORT = 7735

READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")

# file names Windows will not create, with or without an extension
_RESERVED_RE = re.compile(r"^(con|prn|aux|nul|com[0-9]|lpt[0-9])(?=\.|\Z)")

Port = Annotated[int, Field(ge=0, le=65535)]


def slugify(name: str) -> str:
    """A file-name-safe id for a friendly name: "My API (dev)" -> "my-api-dev"."""
    text = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    text = re.sub(r"[^a-z0-9.]+", "-", text).strip("-.")
    text = _RESERVED_RE.sub(r"\1-api", text)
    return text[:64].rstrip("-.") or "backend"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class Listen(_Model):
    """The local side: where clients connect."""

    port: Port = 0  # 0: pick a random free port every start
    external: bool = False  # accept connections from other machines
    https: bool = False
    # with https: "auto" (generate and reuse a self-signed pair), the name of a pair in
    # ~/.prehole/certs, or the path of a PEM certificate (then `key` is its private key's path)
    cert: str = "auto"
    key: str = ""

    @property
    def bind_host(self) -> str:
        return "0.0.0.0" if self.external else "127.0.0.1"


class LocalAuth(_Model):
    """What a client must present to use the local port. The values are in the secrets file."""

    mode: Literal["basic", "header", "none"] = "basic"
    header: str = "X-API-Key"  # for mode = "header"
    # Accept the same credentials in the first websocket message, {"type": "auth", "token": "..."},
    # from clients that cannot send headers when they open a websocket.
    websocket_message: bool = False

    @field_validator("header")
    @classmethod
    def _header_name(cls, value: str) -> str:
        if not HEADER_NAME_RE.match(value):
            raise ValueError(f"{value!r} is not a valid header name")
        return value


class OAuth(_Model):
    """OAuth 2 / OpenID Connect sign-in, managed by prehole."""

    issuer: str = ""  # endpoints are discovered from here...
    authorize_url: str = ""  # ...unless they are given
    token_url: str = ""
    client_id: str = "prehole"
    flow: Literal["browser", "client_credentials"] = "browser"
    scopes: list[str] = Field(default_factory=lambda: ["openid"])
    audience: str = ""
    extra_params: dict[str, str] = Field(default_factory=dict)  # added to the authorize request
    redirect_host: Literal["127.0.0.1", "localhost"] = "127.0.0.1"
    redirect_port: Port = DEFAULT_LOGIN_PORT
    redirect_path: str = "/callback"
    send: Literal["access_token", "id_token"] = "access_token"

    @property
    def redirect_uri(self) -> str:
        return f"http://{self.redirect_host}:{self.redirect_port}{self.redirect_path}"

    @model_validator(mode="after")
    def _endpoints(self) -> OAuth:
        if not self.issuer and not self.token_url:
            raise ValueError("oauth needs an issuer, or a token_url (and authorize_url)")
        if not self.issuer and self.flow == "browser" and not self.authorize_url:
            raise ValueError("oauth browser sign-in needs an issuer or an authorize_url")
        for url in (self.issuer, self.authorize_url, self.token_url):
            if url and urlsplit(url).scheme not in ("http", "https"):
                raise ValueError(f"{url!r} is not an http(s) URL")
        if not self.redirect_path.startswith("/"):
            raise ValueError("redirect_path must start with /")
        return self


class Headers(_Model):
    """Headers changed on every request to the backend. Values may hold {secret:NAME}/{env:NAME}."""

    set: dict[str, str] = Field(default_factory=dict)
    remove: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _names(self) -> Headers:
        for name in (*self.set, *self.remove):
            if not HEADER_NAME_RE.match(name):
                raise ValueError(f"{name!r} is not a valid header name")
        for value in self.set.values():
            if "\r" in value or "\n" in value:
                raise ValueError("header values cannot contain line breaks")
        return self


class Policy(_Model):
    """What may go through. Rules are "[METHOD[,METHOD]] /path/glob"; see engine/policy.py."""

    read_only: bool = False
    # requests read-only mode still lets through although their method is a write (or they are a
    # websocket, method WS), e.g. "POST /api/*/filter" for an API that searches with POST
    read_only_allow: list[str] = Field(default_factory=list)
    allow: list[str] = Field(default_factory=list)  # empty: everything not denied
    deny: list[str] = Field(default_factory=list)  # deny always wins

    @field_validator("read_only_allow", "allow", "deny")
    @classmethod
    def _rules(cls, value: list[str], info: ValidationInfo) -> list[str]:
        from prehole.engine.policy import Rule  # here: policy.py imports this module

        for text in value:
            Rule.parse(text, graphql=info.field_name == "read_only_allow")
        return value


class Backend(_Model):
    """How prehole connects to and treats the backend."""

    verify_tls: bool = True
    ca_file: str = ""  # trust this PEM file as well as the system's CAs
    rewrite_urls: bool = True  # backend URLs in responses become local ones
    # keep the backend's Set-Cookie headers from the client. None: only when prehole signs the
    # requests, as the cookies could then be credentials the client should not see
    strip_cookies: bool | None = None
    mask_credentials: bool = True  # blank out prehole's credential if a response echoes it
    connect_timeout: float = Field(default=30, gt=0, allow_inf_nan=False)


class Logging(_Model):
    access: bool = True  # one line per request, combined log format
    bodies: bool = False  # full requests and responses, HAR
    max_mb: float = Field(default=20, gt=0, le=1_000_000, allow_inf_nan=False)  # per file
    keep_days: int = Field(default=14, ge=1)


class Client(_Model):
    """How tools are pointed here. Values may use {url} {host} {port} {user} {password} {key}.

    Both are laid over the recipe's variables; an empty value takes one away.
    """

    env: dict[str, str] = Field(default_factory=dict)
    # only for `prehole exec`: these reach too far for a whole shell, such as HTTP_PROXY
    exec_env: dict[str, str] = Field(default_factory=dict)


class Tunnel(_Model):
    """Send requests from another machine, over ssh or through a SOCKS proxy."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True, hide_input_in_errors=True)

    via: str = ""  # [user@]host[:port], a Host of ~/.ssh/config, or socks5://host:port
    key_file: str = ""  # a private key to use besides the usual ones and the agent
    jump: str = ""  # machines to go through first, like ssh -J, separated by commas
    sign_in: bool = False  # token requests go through the tunnel too

    @field_validator("via")
    @classmethod
    def _via(cls, value: str) -> str:
        if value:
            parse_via(value)
        scheme, sep, rest = value.partition("://")
        return scheme.lower() + sep + rest if sep else value

    @field_validator("jump")
    @classmethod
    def _jump(cls, value: str) -> str:
        parse_jumps(value)
        return value

    @field_validator("key_file")
    @classmethod
    def _key_file(cls, value: str) -> str:
        if not value.isprintable():
            raise ValueError("it cannot hold control characters")
        return value

    @model_validator(mode="after")
    def _socks(self) -> Tunnel:
        if self.via.startswith("socks5:") and (self.jump or self.key_file):
            raise ValueError("a SOCKS proxy takes no jump host or ssh key")
        return self


class Profile(_Model):
    schema_version: int = Field(default=SCHEMA_VERSION, alias="schema")
    name: str = ""  # friendly; the host name when left out
    url: str  # the backend, with an optional base path: requests to /x go to <url>/x
    enabled: bool = True
    recipe: str = ""  # the recipe it was made from, for hints in the UI
    notes: str = ""
    listen: Listen = Field(default_factory=Listen)
    local_auth: LocalAuth = Field(default_factory=LocalAuth)
    oauth: OAuth | None = None
    headers: Headers = Field(default_factory=Headers)
    policy: Policy = Field(default_factory=Policy)
    backend: Backend = Field(default_factory=Backend)
    logging: Logging = Field(default_factory=Logging)
    tunnel: Tunnel = Field(default_factory=Tunnel)
    client: Client = Field(default_factory=Client)

    model_config = ConfigDict(extra="forbid", validate_assignment=True, populate_by_name=True)

    # client.env and client.exec_env entries an import left out; never saved
    _dropped_env: dict[str, str] = PrivateAttr(default_factory=dict)

    @property
    def dropped_env(self) -> dict[str, str]:
        """Variables left out when this profile was imported, each with the reason."""
        return self._dropped_env

    @model_validator(mode="before")
    @classmethod
    def _default_name(cls, data: object) -> object:
        if isinstance(data, dict) and not data.get("name") and data.get("url"):
            data = {**data, "name": urlsplit(str(data["url"])).hostname or "backend"}
        return data

    @field_validator("schema_version")
    @classmethod
    def _known_schema(cls, value: int) -> int:
        if value > SCHEMA_VERSION:
            raise ValueError(f"made by a newer prehole (schema {value}): upgrade to open it")
        return value

    @field_validator("url")
    @classmethod
    def _backend_url(cls, value: str) -> str:
        parts = urlsplit(value.strip())
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("the backend must be a full http:// or https:// URL")
        if parts.username or parts.password:
            raise ValueError("put credentials in a secret, not in the backend URL")
        if parts.query or parts.fragment:
            raise ValueError("the backend URL cannot have a query or fragment")
        _ = parts.port  # raises ValueError when it is not a number
        return value.strip().rstrip("/")

    @property
    def signs_requests(self) -> bool:
        """Prehole adds credentials of its own to requests."""
        return self.oauth is not None or any("{" in v for v in self.headers.set.values())

    @property
    def strips_cookies(self) -> bool:
        strip = self.backend.strip_cookies
        return self.signs_requests if strip is None else strip

"""Which headers cross the proxy, and what of them may be shown."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from urllib.parse import unquote_plus

from multidict import CIMultiDict, CIMultiDictProxy

from ..profile import Profile
from ..secrets import Secrets
from .events import HeaderList
from .wire import clean

MASK = "••••"
HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_SECRET_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "apikey",
        "x-auth-token",
        "x-access-token",
        "x-goog-api-key",
        "x-amz-security-token",
        "private-token",
    }
)
_SECRET_PARAMS = frozenset({"access_token", "api_key", "token", "key", "signature"})
_PLACEHOLDER = re.compile(r"\{(secret|env):([^{}]+)\}")
_MIN_SECRET = 4  # shorter strings are too common to blank out wherever they appear


class UnresolvedPlaceholder(Exception):
    """A {secret:NAME} or {env:NAME} with no value. The message is the placeholder."""


def end_to_end(headers: CIMultiDictProxy[str]) -> CIMultiDict[str]:
    """A copy without the hop-by-hop headers and those Connection names."""
    named = {
        token.strip().lower()
        for value in headers.getall("Connection", [])
        for token in value.split(",")
    }
    return CIMultiDict(
        (name, value)
        for name, value in headers.items()
        if name.lower() not in HOP_BY_HOP and name.lower() not in named
    )


def resolve(template: str, secrets: Secrets) -> tuple[str, list[str]]:
    """Fill a header value in. Also returns the secret strings that went into it."""
    used: list[str] = []

    def fill(match: re.Match[str]) -> str:
        kind, name = match.groups()
        value = secrets.values.get(name) if kind == "secret" else os.environ.get(name)
        if not value:
            raise UnresolvedPlaceholder(match.group(0))
        used.append(value)
        return value

    value = _PLACEHOLDER.sub(fill, template)
    if used:
        used.append(value)
    return value, used


def apply_profile(headers: CIMultiDict[str], profile: Profile, secrets: Secrets) -> list[str]:
    """`headers.remove` then `headers.set`, in place. Returns the secrets that were added."""
    added: list[str] = []
    for name in profile.headers.remove:
        headers.popall(name, None)
    for name, template in profile.headers.set.items():
        value, used = resolve(template, secrets)
        headers.popall(name, None)
        headers[name] = value
        added += used
    return added


def worth_masking(secrets: Iterable[str]) -> list[str]:
    """Distinct strings long enough to blank out, longest first."""
    return sorted({s for s in secrets if len(s) >= _MIN_SECRET}, key=len, reverse=True)


def mask_text(text: str, secrets: list[str], replacement: str = MASK) -> str:
    for secret in secrets:
        text = text.replace(secret, replacement)
    return text


def mask_target(target: str, secrets: list[str]) -> str:
    """A path and query (or URL) with credentials blanked out."""
    path, mark, query = target.partition("?")
    if mark:
        pairs = []
        for pair in query.split("&"):
            name, equals, value = pair.partition("=")
            if value and unquote_plus(name).lower() in _SECRET_PARAMS:
                value = MASK
            pairs.append(name + equals + value)
        query = "&".join(pairs)
    return mask_text(path + mark + query, secrets)


def capture(
    headers: CIMultiDictProxy[str] | CIMultiDict[str],
    secrets: list[str],
    secret_names: Iterable[str] = (),
) -> HeaderList:
    """Headers as they may be published: credentials masked."""
    hidden = _SECRET_HEADERS | {name.lower() for name in secret_names}
    result: HeaderList = []
    for name, value in headers.items():
        lower = name.lower()
        if lower in hidden:
            scheme, space, _ = value.partition(" ")
            keep = space and lower in ("authorization", "proxy-authorization")
            value = f"{scheme} {MASK}" if keep else MASK
        elif lower in ("location", "content-location", "referer"):
            value = mask_target(value, secrets)
        else:
            value = mask_text(value, secrets)
        result.append((clean(name), clean(value)))
    return result


def clean_cookie(value: str, secure_ok: bool) -> str:
    """A backend's Set-Cookie made usable on the local address."""
    first, *attributes = value.split(";")
    kept = [first]
    for attribute in attributes:
        name = attribute.partition("=")[0].strip().lower()
        if name == "domain" or (name == "secure" and not secure_ok):
            continue
        kept.append(attribute)
    return ";".join(kept)

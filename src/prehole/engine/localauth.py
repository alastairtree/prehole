"""Who may use the local port: the Host and cross-site checks, and the local credentials."""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import re
from collections.abc import Mapping

from multidict import CIMultiDictProxy

from ..profile import LocalAuth
from ..secrets import Secrets

LOOPBACK_NAMES = ("127.0.0.1", "localhost", "[::1]")
# How a container names the machine it runs on. Unlike the names above, their DNS is not ours to
# trust, so they only count where a local credential is asked for too.
CONTAINER_NAMES = ("host.docker.internal", "gateway.docker.internal", "host.containers.internal")
# names under .localhost always mean this machine (RFC 6761), so no page can rebind them
_LOCALHOST_NAME = re.compile(r"(?:[a-z0-9_-]+\.)+localhost\Z")
CHALLENGE = 'Basic realm="prehole"'


def _equal(given: str, expected: str) -> bool:
    # an empty credential in the secrets file must never let anyone in
    return bool(expected) and hmac.compare_digest(
        given.encode("utf-8", "surrogateescape"), expected.encode()
    )


def host_name(host: str) -> str:
    """The name in a Host header, without its port."""
    if host.startswith("["):
        name, bracket, port = host.partition("]")
        name += bracket
        port = port.removeprefix(":")
    else:
        name, _, port = host.partition(":")
    if port and not port.isdigit():
        return ""
    return name.lower()


def accepted_name(name: str, *, containers: bool) -> bool:
    """Whether a name in a Host header means this machine."""
    if name in LOOPBACK_NAMES or _LOCALHOST_NAME.match(name):
        return True
    return containers and name in CONTAINER_NAMES


def names_this_proxy(origin: str, port: int, *, containers: bool, external: bool) -> bool:
    """Whether the scheme://host:port of a whole-URL request means the proxy on `port`."""
    scheme, _, host = origin.lower().partition("://")
    name = host_name(host)  # empty for one with a user in it
    given = host.rpartition(":")[2] if not host.endswith("]") and ":" in host else ""
    asked = int(given) if given.isdigit() else {"http": 80, "https": 443}.get(scheme, 0)
    if _LOCALHOST_NAME.match(name):
        return asked in (80, port)  # made up for a tool, such as api.github.localhost
    return asked == port and bool(name) and (external or accepted_name(name, containers=containers))


def loopback_host_ok(headers: CIMultiDictProxy[str], *, containers: bool = False) -> bool:
    """On loopback, a Host that does not name this machine is a DNS rebinding attempt."""
    return accepted_name(host_name(headers.get("Host", "")), containers=containers)


def cross_site(headers: CIMultiDictProxy[str], scheme: str, port: int) -> bool:
    """A browser says that another site's page is making this request."""
    if headers.get("Sec-Fetch-Site", "").lower() in ("cross-site", "same-site"):
        return True
    ours = {f"{scheme}://{headers.get('Host', '')}".lower()}
    ours.update(f"{scheme}://{name}:{port}" for name in LOOPBACK_NAMES)
    return any(origin.lower() not in ours for origin in headers.getall("Origin", []))


def cross_site_basic(headers: CIMultiDictProxy[str], scheme: str, port: int) -> bool:
    """As cross_site, for Basic credentials: a browser resends them for any page that asks.

    Tools that are not browsers may send an Origin too, so it only counts where a browser would not
    say more: it leaves out Sec-Fetch-Site on plain http to a name that is not this machine's own.
    """
    site = headers.get("Sec-Fetch-Site", "").lower()
    own = accepted_name(host_name(headers.get("Host", "")), containers=False)
    if site or scheme == "https" or own:
        return site in ("cross-site", "same-site")
    return cross_site(headers, scheme, port)


def header_name(auth: LocalAuth) -> str | None:
    """The header that carries the local credential, which is never forwarded."""
    if auth.mode == "basic":
        return "Authorization"
    return auth.header if auth.mode == "header" else None


def has_credential(headers: Mapping[str, str], auth: LocalAuth) -> bool:
    name = header_name(auth)
    return name is not None and name in headers


def check_headers(headers: CIMultiDictProxy[str], auth: LocalAuth, secrets: Secrets) -> bool:
    name = header_name(auth)
    if name is None:
        return True
    values = headers.getall(name, [])
    if len(values) != 1:
        return False
    value = values[0].strip()
    if auth.mode == "header":
        # some SDKs can only send "Authorization: Bearer <key>", and gh sends "token <key>"
        scheme, _, rest = value.partition(" ")
        prefixed = scheme.lower() in ("bearer", "token") and _equal(rest.strip(), secrets.local_key)
        return _equal(value, secrets.local_key) or prefixed
    scheme, _, encoded = value.partition(" ")
    if scheme.lower() != "basic":
        return False
    try:
        pair = base64.b64decode(encoded.strip(), validate=True)
    except (binascii.Error, ValueError):
        return False
    expected = f"{secrets.local_user}:{secrets.local_password}".encode()
    return bool(secrets.local_password) and hmac.compare_digest(pair, expected)


def _is_local_token(token: object, auth: LocalAuth, secrets: Secrets) -> bool:
    if not isinstance(token, str):
        return False
    pair = f"{secrets.local_user}:{secrets.local_password}"
    matches = [
        bool(secrets.local_password) and _equal(token, pair),
        _equal(token, secrets.local_key),
    ]
    if auth.mode == "header":
        return matches[1]
    return matches[0] if auth.mode == "basic" else any(matches)


def first_message(data: str | bytes, auth: LocalAuth, secrets: Secrets) -> tuple[bool, str | bytes]:
    """Whether a first websocket message signs the client in, and what to pass on.

    A local credential in it is replaced by null, so the backend never sees it.
    """
    try:
        message = json.loads(data)
    except (ValueError, RecursionError):
        return False, data
    if not isinstance(message, dict) or message.get("type") != "auth":
        return False, data
    token = message.get("token")
    signed_in = _is_local_token(token, auth, secrets)
    # redact a credential of any mode, even one the current mode would not accept
    if not (signed_in or _is_local_token(token, LocalAuth(mode="none"), secrets)):
        return False, data
    cleaned = json.dumps({**message, "token": None}, separators=(",", ":"))
    return signed_in, cleaned.encode() if isinstance(data, bytes) else cleaned

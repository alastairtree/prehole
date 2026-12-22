"""Finding a provider's endpoints, and how a backend wants to be signed in to."""

from __future__ import annotations

import asyncio
import json
import re
import ssl
from dataclasses import dataclass, replace
from typing import Any, Literal
from urllib.parse import parse_qs, urljoin, urlsplit, urlunsplit

import aiohttp

from prehole import net
from prehole.profile import Backend, OAuth
from prehole.tunnel.connector import Route
from prehole.tunnel.errors import TunnelError

PROBE_TIMEOUT = 9.5
_REQUEST_TIMEOUT = 5.0
_MAX_DOCUMENT = 512 * 1024
_MAX_REDIRECTS = 5
_WELL_KNOWN = ("openid-configuration", "oauth-authorization-server")


class AuthError(Exception):
    """Signing in cannot work as things are; the message says why, for people."""


@dataclass(frozen=True)
class Endpoints:
    """What we need to know about an identity provider."""

    issuer: str = ""
    authorize_url: str = ""
    token_url: str = ""
    end_session_url: str = ""
    device_authorization_url: str = ""
    revocation_url: str = ""
    token_auth_methods: tuple[str, ...] = ()
    iss_parameter_supported: bool = False


@dataclass(frozen=True)
class ProbeResult:
    """How a backend answered somebody with no credentials."""

    reachable: bool
    status: int | None = None
    tls_error: bool = False
    auth: Literal["none", "oidc", "basic", "bearer", "unknown"] = "unknown"
    issuer: str = ""
    provider: str = ""
    summary: str = ""
    detail: str = ""
    authorize_url: str = ""


def clean(text: object, limit: int = 300) -> str:
    """Make text from somewhere else safe to show on one line."""
    line = "".join(c if c.isprintable() else " " for c in str(text))
    return " ".join(line.split())[:limit]


async def read_bounded(response: aiohttp.ClientResponse) -> bytes | None:
    """The body of a provider's answer, or None when it is too big to be one."""
    body = bytearray()
    async for chunk in response.content.iter_chunked(65536):
        body += chunk
        if len(body) > _MAX_DOCUMENT:
            return None
    return bytes(body)


def _printable(url: str) -> str:
    if not url.isprintable():
        raise AuthError(f"refusing an endpoint with control characters in it: {clean(url)}")
    return url


async def _get_json(session: aiohttp.ClientSession, url: str) -> tuple[int, dict[str, Any] | None]:
    async with session.get(
        url,
        headers={"Accept": "application/json"},
        proxy=net.proxy_for_session(session, url),
        allow_redirects=False,
        timeout=aiohttp.ClientTimeout(total=_REQUEST_TIMEOUT),
    ) as response:
        if response.status != 200:
            return response.status, None
        body = await read_bounded(response)
    if body is None:
        return 200, None
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):
        return 200, None
    return 200, document if isinstance(document, dict) else None


def _metadata_urls(issuer: str) -> list[str]:
    base = issuer.rstrip("/")
    parts = urlsplit(base)
    urls = [f"{base}/.well-known/{name}" for name in _WELL_KNOWN]
    if parts.path:  # RFC 8414 puts the well-known part before the issuer's path
        urls += [
            urlunsplit((parts.scheme, parts.netloc, f"/.well-known/{name}{parts.path}", "", ""))
            for name in _WELL_KNOWN[::-1]
        ]
    return urls


def _secure(url: str, issuer: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme == "https":
        return True
    if parts.scheme != "http" or not parts.hostname:
        return False
    return net.is_loopback(parts.hostname) or urlsplit(issuer).scheme == "http"


async def _fetch_metadata(session: aiohttp.ClientSession, issuer: str) -> Endpoints:
    try:
        return await _read_metadata(session, issuer)
    except (ValueError, TypeError, RecursionError) as error:  # whatever a hostile document does
        raise AuthError(f"{clean(issuer)} sent a discovery document that cannot be read") from error


async def _read_metadata(session: aiohttp.ClientSession, issuer: str) -> Endpoints:
    problem = "it has no discovery document"
    for url in _metadata_urls(issuer):
        try:
            status, document = await _get_json(session, url)
        except (aiohttp.ClientSSLError, ssl.SSLError) as error:
            raise AuthError(
                f"the certificate of {clean(issuer)} is not trusted here: name the file of the "
                "authority that signed it (extra CA file, backend.ca_file), or, if you are sure of "
                "the server, stop checking (check certificate, backend.verify_tls)"
            ) from error
        except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as error:
            raise AuthError(
                f"cannot reach {clean(issuer)} ({type(error).__name__}): check the issuer URL "
                "and your network"
            ) from error
        if document is None:
            if status != 404:
                problem = f"its discovery document could not be read (HTTP {status})"
            continue
        found = str(document.get("issuer", ""))
        if found.rstrip("/") != issuer.rstrip("/"):
            problem = f"its discovery document is for another issuer, {clean(found)!r}"
            continue

        def text(name: str, source: dict[str, Any] = document) -> str:
            value = source.get(name, "")
            return value if isinstance(value, str) else ""

        result = Endpoints(
            issuer=found,
            authorize_url=text("authorization_endpoint"),
            token_url=text("token_endpoint"),
            end_session_url=text("end_session_endpoint"),
            device_authorization_url=text("device_authorization_endpoint"),
            revocation_url=text("revocation_endpoint"),
            token_auth_methods=tuple(
                str(m) for m in document.get("token_endpoint_auth_methods_supported") or []
            ),
            iss_parameter_supported=document.get("authorization_response_iss_parameter_supported")
            is True,
        )
        for endpoint in (
            result.authorize_url,
            result.token_url,
            result.end_session_url,
            result.device_authorization_url,
            result.revocation_url,
        ):
            if endpoint and not _secure(_printable(endpoint), issuer):
                raise AuthError(
                    f"{clean(issuer)} advertises an endpoint that is not https: {clean(endpoint)}"
                )
        return result
    raise AuthError(f"{clean(issuer)} does not look like a sign-in provider: {problem}")


async def endpoints(oauth: OAuth, backend: Backend, route: Route | None = None) -> Endpoints:
    """The provider's endpoints: discovered from the issuer, with explicit URLs winning."""
    found = Endpoints()
    if oauth.issuer:
        try:
            async with net.json_session(backend, route) as session:
                found = await _fetch_metadata(session, oauth.issuer)
        except AuthError:
            enough = oauth.token_url and (oauth.authorize_url or oauth.flow != "browser")
            if not enough:
                raise
            found = Endpoints(issuer=oauth.issuer)
    found = replace(
        found,
        authorize_url=oauth.authorize_url or found.authorize_url,
        token_url=oauth.token_url or found.token_url,
    )
    if not found.token_url:
        raise AuthError("the provider has no token endpoint: set oauth.token_url")
    if oauth.flow == "browser" and not found.authorize_url:
        raise AuthError("the provider has no authorization endpoint: set oauth.authorize_url")
    _printable(found.authorize_url)
    _printable(found.token_url)
    return found


# -- probing a backend -------------------------------------------------------------------------


@dataclass
class _Answer:
    status: int
    url: str
    challenges: list[str]
    content_type: str
    redirected: bool
    authorize_url: str = ""


def _is_authorization_request(url: str) -> bool:
    query = parse_qs(urlsplit(url).query)
    return "client_id" in query and "response_type" in query


async def _visit(session: aiohttp.ClientSession, url: str, accept: str) -> _Answer:
    redirected = False
    for _ in range(_MAX_REDIRECTS + 1):
        async with session.get(
            url,
            headers={"Accept": accept},
            proxy=net.proxy_for_session(session, url),
            allow_redirects=False,
            timeout=aiohttp.ClientTimeout(total=_REQUEST_TIMEOUT),
        ) as response:
            answer = _Answer(
                response.status,
                url,
                response.headers.getall("WWW-Authenticate", []),
                response.content_type,
                redirected,
            )
            location = response.headers.get("Location", "")
        if not (300 <= answer.status < 400 and location):
            break
        target = urljoin(url, location)
        if urlsplit(target).scheme not in ("http", "https"):
            break
        if _is_authorization_request(target):
            answer.authorize_url = target
            break
        url, redirected = target, True
    return answer


def _guess_issuers(authorize_url: str) -> list[str]:
    """Likely issuers for an authorization endpoint, best first."""
    parts = urlsplit(authorize_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    path = parts.path.rstrip("/")
    guesses: list[str] = []
    if match := re.match(r"^(.*/realms/[^/]+)/protocol/openid-connect/auth$", path):
        guesses.append(origin + match[1])
    if match := re.match(r"^(/[^/]+)/oauth2/v2\.0/authorize$", path):
        guesses.append(f"{origin}{match[1]}/v2.0")
    if match := re.match(r"^(.*/oauth2/(?!v\d)[^/]+)/v1/authorize$", path):
        guesses.append(origin + match[1])
    segments = [s for s in path.split("/") if s]
    for length in range(len(segments) - 1, -1, -1):
        guesses.append(origin + "".join(f"/{s}" for s in segments[:length]))
    return list(dict.fromkeys(guesses))[:8]


def _provider_name(authorize_url: str) -> str:
    parts = urlsplit(authorize_url)
    host, path = (parts.hostname or "").lower(), parts.path
    if "/protocol/openid-connect/" in path:
        return "Keycloak"
    for suffix, name in (
        ("login.microsoftonline.com", "Microsoft Entra ID"),
        ("okta.com", "Okta"),
        ("oktapreview.com", "Okta"),
        ("auth0.com", "Auth0"),
        ("accounts.google.com", "Google"),
        ("amazoncognito.com", "Amazon Cognito"),
        ("gitlab.com", "GitLab"),
    ):
        if host == suffix or host.endswith("." + suffix):
            return name
    if "/oauth2/v2.0/authorize" in path:
        return "Microsoft Entra ID"
    if re.search(r"/oauth2/([^/]+/)?v1/authorize$", path):
        return "Okta"
    return ""


async def _find_issuer(session: aiohttp.ClientSession, authorize_url: str) -> str:
    guesses = _guess_issuers(authorize_url)
    wanted = urlsplit(authorize_url).path

    async def check(issuer: str) -> Endpoints | None:
        try:
            return await _fetch_metadata(session, issuer)
        except AuthError:
            return None

    documents = await asyncio.gather(*(check(issuer) for issuer in guesses))
    found = [d for d in documents if d is not None]
    for document in found:  # one that names this very endpoint beats one that merely exists
        if urlsplit(document.authorize_url).path == wanted:
            return document.issuer
    if found:
        return found[0].issuer
    # nothing answered: keep a guess only where the URL's shape is unambiguous
    specific = ("/protocol/openid-connect/auth", "/oauth2/v2.0/authorize", "/v1/authorize")
    return guesses[0] if wanted.endswith(specific) else ""


async def _resource_issuer(session: aiohttp.ClientSession, challenges: list[str]) -> str:
    """RFC 9728: a Bearer challenge can say where to find the resource's authorization server."""
    for challenge in challenges:
        match = re.search(r'resource_metadata="?([^",\s]+)', challenge)
        if not match or urlsplit(match[1]).scheme not in ("http", "https"):
            continue
        try:
            _, document = await _get_json(session, match[1])
        except (aiohttp.ClientError, TimeoutError, OSError, ValueError):
            continue
        servers = (document or {}).get("authorization_servers")
        first = servers[0] if isinstance(servers, list) and servers else None
        if (
            isinstance(first, str)
            and first.isprintable()
            and urlsplit(first).scheme in ("http", "https")
        ):
            return first
    return ""


async def _classify(session: aiohttp.ClientSession, url: str) -> ProbeResult:
    answers = await asyncio.gather(
        _visit(session, url, "text/html,application/xhtml+xml,*/*;q=0.8"),
        _visit(session, url, "application/json"),
        return_exceptions=True,
    )
    good = [a for a in answers if isinstance(a, _Answer)]
    if not good:
        raise next(a for a in answers if isinstance(a, BaseException))
    api = good[-1]
    challenges = [c for a in good for c in a.challenges]
    schemes = {c.split(None, 1)[0].lower() for c in challenges if c.strip()}
    status = api.status

    authorize = next((a.authorize_url for a in good if a.authorize_url), "")
    if authorize:
        issuer = await _find_issuer(session, authorize)
        name = _provider_name(authorize)
        endpoint = authorize.partition("?")[0]
        return ProbeResult(
            True,
            status,
            auth="oidc",
            issuer=issuer,
            provider=name,
            authorize_url=endpoint,
            summary=f"Signs in with {name or 'OpenID Connect'}"
            + (f" (issuer {clean(issuer)})" if issuer else ""),
            detail=f"A browser is sent to {clean(endpoint)}."
            + ("" if issuer else " The issuer could not be worked out."),
        )
    if issuer := await _resource_issuer(session, challenges):
        name = _provider_name(issuer)
        return ProbeResult(
            True,
            status,
            auth="oidc",
            issuer=issuer,
            provider=name,
            summary=f"Wants a token from {clean(issuer)}",
            detail="The backend names its authorization server in its 401 answer.",
        )
    if "bearer" in schemes:
        return ProbeResult(
            True,
            status,
            auth="bearer",
            summary="Wants a bearer token",
            detail=f"WWW-Authenticate: {clean(challenges[0])}",
        )
    if "basic" in schemes:
        return ProbeResult(
            True,
            status,
            auth="basic",
            summary="Wants a username and password (basic authentication)",
        )
    refused = [a.status for a in good if a.status in (401, 403, 407)]
    if refused:
        return ProbeResult(
            True,
            status,
            summary=f"Refuses requests without credentials (HTTP {refused[-1]})",
            detail="It does not say which kind of credentials it wants.",
        )
    login_page = any(
        a.redirected and re.search(r"log[-_]?in|sign[-_]?in|auth|sso", urlsplit(a.url).path, re.I)
        for a in good
    )
    if login_page:
        return ProbeResult(
            True,
            status,
            summary="Sends you to a sign-in page of its own",
            detail="Not one prehole recognises.",
        )
    if 200 <= status < 300:
        return ProbeResult(
            True, status, auth="none", summary="Answers without asking for credentials"
        )
    return ProbeResult(
        True,
        status,
        summary=f"Answered HTTP {status} without saying how to sign in",
        detail="Try the URL of something in the API that needs you to be signed in.",
    )


async def _probe_once(url: str, backend: Backend, route: Route | None) -> ProbeResult:
    async with net.json_session(backend, route) as session:
        return await _classify(session, url)


def _is_tls_error(error: BaseException) -> bool:
    return isinstance(error, (aiohttp.ClientSSLError, ssl.SSLError))


async def probe(url: str, backend: Backend, route: Route | None = None) -> ProbeResult:
    """Find out how a backend wants to be signed in to, given only its URL. Never raises.

    With a `route` the backend is looked at from the far side of its tunnel, which the caller
    should have waited for (`Lease.ready`).
    """
    tls_error = False
    try:
        async with asyncio.timeout(PROBE_TIMEOUT):
            try:
                return await _probe_once(url, backend, route)
            except Exception as error:
                if not _is_tls_error(error) or not backend.verify_tls:
                    raise
            tls_error = True
            unverified = backend.model_copy(update={"verify_tls": False, "ca_file": ""})
            result = await _probe_once(url, unverified, route)
            note = (
                "Its TLS certificate is not trusted here, so this was checked without "
                "verifying it. Set backend.ca_file to its certificate authority."
            )
            return replace(
                result,
                tls_error=True,
                summary=f"{result.summary} (untrusted TLS certificate)",
                detail=f"{note} {result.detail}".strip(),
            )
    except TimeoutError:
        problem = "it did not answer in time"
    except TunnelError as error:
        problem = error.message
    except Exception as error:  # the promise is to never raise
        problem = type(error).__name__
    return ProbeResult(
        False,
        tls_error=tls_error,
        summary="Could not reach the backend",
        detail=f"{clean(url)}: {problem}",
    )

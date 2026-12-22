"""Turning a client's headers into the backend's, and prehole's answer when that fails."""

from __future__ import annotations

from dataclasses import dataclass

from aiohttp import web
from multidict import CIMultiDict
from yarl import URL

from ..auth.base import Authenticator, SignInRequired
from ..auth.oauth import ProviderUnavailable
from . import replies
from .events import Verdict
from .exchange import Config, Tracked
from .headers import UnresolvedPlaceholder, apply_profile, end_to_end, mask_target, worth_masking
from .localauth import header_name


@dataclass
class Signed:
    headers: CIMultiDict[str]
    auth: dict[str, str]  # what the authenticator gave, to report if the backend rejects it
    added: list[str]  # the credentials prehole put in


async def sign(
    authenticator: Authenticator, config: Config, request: web.BaseRequest, tracked: Tracked
) -> Signed:
    headers = end_to_end(request.headers)
    for name in ("Host", "Expect", header_name(config.profile.local_auth)):
        if name:
            headers.popall(name, None)
    added = apply_profile(headers, config.profile, config.secrets)
    auth = await authenticator.headers()
    for name, value in auth.items():
        headers.popall(name, None)
        headers[name] = value
        added += [value, value.partition(" ")[2]]
    if auth:
        added += authenticator.credentials()
        tracked.secret_headers += [n for n in auth if n not in tracked.secret_headers]
    added = worth_masking(added)
    tracked.add_secrets(added)
    return Signed(headers, auth, added)


def sign_failure(error: Exception, slug: str, tracked: Tracked) -> web.Response:
    """The answer when `sign` (or `Authenticator.rejected`) raised."""
    if isinstance(error, ProviderUnavailable):
        tracked.note(f"the sign-in provider is unavailable: {error}", Verdict.ERROR)
        return replies.error(502, "provider_unavailable", tracked.ex.note)
    if isinstance(error, SignInRequired):
        tracked.note(str(error) or "sign-in required", Verdict.SIGN_IN)
        return replies.error(
            511, "sign_in_required", f"Not signed in to the backend. Run: prehole login {slug}"
        )
    if isinstance(error, UnresolvedPlaceholder):
        message = f"No value for {error}"
        tracked.note(message, Verdict.ERROR)
        return replies.error(502, "unresolved_placeholder", message)
    raise error


def backend_url(config: Config, target: str) -> URL:
    """The fixed backend plus the client's path and query, byte for byte."""
    base = URL(config.profile.url)
    # the whole target as the "path": yarl would otherwise drop an empty query
    return URL.build(
        scheme=base.scheme,
        authority=base.raw_authority,
        path=base.raw_path.rstrip("/") + target,
        encoded=True,
    )


def shown_url(config: Config, target: str, tracked: Tracked) -> str:
    base = URL(config.profile.url)
    origin = f"{base.scheme}://{base.raw_authority}{base.raw_path.rstrip('/')}"
    return origin + mask_target(target, tracked.secrets)

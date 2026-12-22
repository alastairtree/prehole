"""The life of a token: asking for it, keeping it fresh, signing requests with it, ending it."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import math
import time
import weakref
from collections.abc import AsyncGenerator, Callable
from typing import Any
from urllib.parse import quote_plus

import aiohttp
import filelock

from prehole import net
from prehole.auth.base import AuthState, AuthStatus, SignInRequired
from prehole.auth.discovery import AuthError, Endpoints, clean, endpoints, read_bounded
from prehole.profile import Backend, OAuth
from prehole.secrets import Secrets, Token
from prehole.store import Store
from prehole.tunnel import TunnelError, TunnelPool
from prehole.tunnel.connector import Route
from prehole.tunnel.signin import sign_in_route

_REQUEST_TIMEOUT = 30.0
_LOCK_TIMEOUT = 60.0
_CLOSE_TIMEOUT = 10.0
_MAX_LIFETIME = 10 * 365 * 86400.0
_TEMPORARY_CODES = frozenset({"temporarily_unavailable", "server_error", "slow_down"})


class TokenRequestError(AuthError):
    """The provider said no to a token request. `code` is its OAuth error code."""

    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code


class ProviderUnavailable(AuthError, aiohttp.ClientConnectionError):
    """No answer to rely on from the provider; worth trying again (a 502 to a client)."""


# -- the token endpoint ------------------------------------------------------------------------


def claims(token: str) -> dict[str, Any]:
    """The payload of a JWT, unverified; empty for an opaque token."""
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    try:
        payload = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        document = json.loads(payload)
    except (ValueError, RecursionError):
        return {}
    return document if isinstance(document, dict) else {}


def _lifetime(value: object) -> float | None:
    """Seconds, if the value is a sensible number of them; anything else is unknown."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        seconds = float(value)
    except (ValueError, OverflowError):
        return None
    return seconds if math.isfinite(seconds) and 0 < seconds <= _MAX_LIFETIME else None


def _expiry(token: str, now: float) -> float | None:
    """The `exp` claim of a JWT, when it is a believable time."""
    value = claims(token).get("exp")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if 0 < value <= now + _MAX_LIFETIME else None


def token_from_response(
    data: dict[str, Any], oauth: OAuth, now: float, previous: Token | None = None
) -> Token:
    """A Token from a token endpoint's answer; `previous` is what was refreshed."""

    def text(name: str) -> str:
        value = data.get(name)
        return value if isinstance(value, str) else ""

    access = text("access_token")
    if not access:
        raise ProviderUnavailable("the provider's answer had no access token")
    id_token = text("id_token") or (previous.id_token if previous else "")
    if oauth.send == "id_token" and not id_token:
        raise AuthError('the provider sent no id_token: add "openid" to oauth.scopes')

    refresh = text("refresh_token")
    if not all(value.isprintable() for value in (access, refresh, id_token)):
        raise ProviderUnavailable("the provider sent a token with unprintable characters")

    lifetime = _lifetime(data.get("expires_in"))
    expires_at = None if lifetime is None else now + lifetime
    # An `exp` already past on a token just issued means the clocks disagree: ignore it.
    # (An id_token kept from before is another matter: it really is that old.)
    if oauth.send == "id_token":
        exp = _expiry(id_token, now)
        if exp and (exp > now or not text("id_token")):
            expires_at = exp
    elif expires_at is None:
        exp = _expiry(access, now)
        expires_at = exp if exp and exp > now else None

    refresh_lifetime = _lifetime(
        data.get("refresh_expires_in", data.get("refresh_token_expires_in"))
    )
    refresh_expires_at = now + refresh_lifetime if refresh_lifetime else None
    if not refresh and previous:
        refresh = previous.refresh_token
        refresh_expires_at = refresh_expires_at or previous.refresh_expires_at

    return Token(
        access_token=access,
        refresh_token=refresh,
        id_token=id_token,
        token_type=text("token_type") or "Bearer",
        scope=text("scope") or (previous.scope if previous else ""),
        obtained_at=now,
        signed_in_at=previous.signed_in_at if previous else now,
        expires_at=expires_at,
        refresh_expires_at=refresh_expires_at,
    )


def client_auth(
    found: Endpoints, oauth: OAuth, client_secret: str, form: dict[str, str]
) -> dict[str, str]:
    """Add the client's identity to a request to the provider; returns headers to send."""
    methods = found.token_auth_methods
    if client_secret and not (
        methods and "client_secret_basic" not in methods and "client_secret_post" in methods
    ):
        pair = f"{quote_plus(oauth.client_id)}:{quote_plus(client_secret)}"
        return {"Authorization": "Basic " + base64.b64encode(pair.encode()).decode()}
    form["client_id"] = oauth.client_id
    if client_secret:
        form["client_secret"] = client_secret
    return {}


async def request_token(
    found: Endpoints,
    oauth: OAuth,
    backend: Backend,
    client_secret: str,
    form: dict[str, str],
    route: Route | None = None,
) -> dict[str, Any]:
    """POST to the token endpoint. TokenRequestError: refused; ProviderUnavailable: try later."""
    form = dict(form)
    sensitive = [client_secret] + [
        form.get(name, "") for name in ("code", "code_verifier", "refresh_token")
    ]
    headers = {"Accept": "application/json", **client_auth(found, oauth, client_secret, form)}
    url = found.token_url
    try:
        async with (
            net.json_session(backend, route) as session,
            session.post(
                url,
                data=form,
                headers=headers,
                proxy=net.proxy_for_session(session, url),
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=_REQUEST_TIMEOUT),
            ) as response,
        ):
            status = response.status
            body = await read_bounded(response)
    except (aiohttp.ClientError, TimeoutError, OSError) as error:
        why = str(error) if isinstance(error, TunnelError) else type(error).__name__
        raise ProviderUnavailable(f"cannot reach the sign-in provider ({why})") from None
    if body is None:
        raise ProviderUnavailable("the sign-in provider's answer was far too big")
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        data = {}
    if status == 200 and data:
        return data
    code = data.get("error")
    if status not in (400, 401, 403) or not isinstance(code, str) or code in _TEMPORARY_CODES:
        raise ProviderUnavailable(f"the sign-in provider answered HTTP {status}")
    description = str(data.get("error_description", ""))
    for value in filter(None, sensitive):
        description = description.replace(value, "…")
    code, description = clean(code, 60), clean(description)
    raise TokenRequestError(explain_error(code, description, oauth), code)


def explain_error(code: str, description: str, oauth: OAuth) -> str:
    """A provider's error in plain words."""
    said = f"{code}: {description}" if description else code
    if "redirect" in description.lower() or "redirect_uri" in code:
        return (
            f"the provider does not accept the redirect URI: register {oauth.redirect_uri} "
            f"for the client {oauth.client_id!r} ({said})"
        )
    if code in ("invalid_client", "unauthorized_client"):
        return (
            f"the provider does not accept the client {oauth.client_id!r}: check oauth.client_id "
            f"(and the client secret, and that this flow is enabled for it) ({said})"
        )
    if code == "access_denied":
        return f"the sign-in was refused ({said})"
    if code == "invalid_scope":
        return f"the provider does not allow the scopes {' '.join(oauth.scopes)!r} ({said})"
    if code == "invalid_grant":
        return f"the provider no longer accepts this sign-in ({said})"
    return f"the provider refused ({said})"


# -- the secrets file lock ---------------------------------------------------------------------

_local_locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, asyncio.Lock]] = (
    weakref.WeakKeyDictionary()
)


@contextlib.asynccontextmanager
async def secrets_locked(store: Store, slug: str) -> AsyncGenerator[None]:
    """Hold the secrets file's lock, waiting without blocking the event loop."""
    lock = store.secrets_lock(slug)
    loop = asyncio.get_running_loop()
    # the file lock is reentrant in this thread, so tasks here need a lock of their own
    local = _local_locks.setdefault(loop, {}).setdefault(str(lock.lock_file), asyncio.Lock())
    async with local:
        deadline = loop.time() + _LOCK_TIMEOUT
        while True:
            try:
                # taken in this thread, so that store writes made while holding it can re-enter
                lock.acquire(blocking=False)
                break
            except filelock.Timeout:
                if loop.time() > deadline:
                    raise ProviderUnavailable("the secrets file stayed locked") from None
                await asyncio.sleep(0.05)
        try:
            yield
        finally:
            lock.release()


def _save(store: Store, slug: str, token: Token | None) -> None:
    def change(secrets: Secrets) -> None:
        secrets.token = token

    store.update_secrets(slug, change)


# -- the authenticator -------------------------------------------------------------------------


def _same(a: Token | None, b: Token | None) -> bool:
    if a is None or b is None:
        return a is b
    return (a.access_token, a.refresh_token, a.id_token) == (
        b.access_token,
        b.refresh_token,
        b.id_token,
    )


class OAuthAuthenticator:
    """Signs requests with a token from the store, and keeps it fresh."""

    #: seconds between forced refreshes after 401s, and between proactive ones
    forced_interval = 10.0
    min_interval = 5.0
    max_backoff = 60.0

    def __init__(
        self,
        slug: str,
        store: Store,
        on_change: Callable[[str], None] = lambda message: None,
        *,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.slug = slug
        self.store = store
        self.route: Route | None = None  # set when tokens are to be fetched through a tunnel
        self._on_change = on_change
        self._clock = clock  # what token times are compared with
        self._monotonic = monotonic  # for intervals, which a clock correction must not stretch
        self._token: Token | None = None
        self._client_secret = ""
        self._loaded = False
        self._found: Endpoints | None = None
        self._settings: tuple[OAuth, Backend] | None = None
        self._inflight: asyncio.Task[None] | None = None
        self._task: asyncio.Task[None] | None = None
        self._wake = asyncio.Event()
        self._problem = ""  # why the last refresh failed
        self._refused: tuple[str, str] | None = None  # (refresh token, client secret)
        self._rejected = ""  # an access token the backend would not take
        self._failures = 0
        self._forced_at = float("-inf")
        self._not_before = float("-inf")  # the next proactive refresh
        self._retry_at = float("-inf")  # after trouble
        self._told = False  # that a sign-in is needed
        # a token the provider gave us that could not be written yet, and what it replaced
        self._unsaved: Token | None = None
        self._replaced: Token | None = None
        self._save_failures = 0
        self._save_at = 0.0

    # configuration and state

    def _config(self) -> tuple[OAuth, Backend]:
        # read once: a changed profile gets a new authenticator
        if self._settings is None:
            profile = self.store.load(self.slug)
            if profile.oauth is None:
                raise SignInRequired(f"{self.slug} has no OAuth sign-in configured")
            self._settings = profile.oauth, profile.backend
        return self._settings

    def _load(self) -> None:
        if self._loaded or not self._exists():  # reading would create a deleted secrets file
            return
        secrets = self.store.secrets(self.slug)
        self._token, self._client_secret = secrets.token, secrets.client_secret
        self._loaded = True

    def _exists(self) -> bool:
        return self.store.home.profile_file(self.slug).is_file()

    def _backoff(self, failures: int) -> float:
        return min(self.max_backoff, 2.0 ** min(failures - 1, 16))

    def _notify(self, message: str) -> None:
        with contextlib.suppress(Exception):
            self._on_change(message)

    def _sign_in_message(self) -> str:
        why = f" ({self._problem})" if self._problem else ""
        return f"sign in with: prehole login {self.slug}{why}"

    def _value(self, token: Token) -> str:
        return token.id_token if self._config()[0].send == "id_token" else token.access_token

    def _headers_for(self, token: Token) -> dict[str, str]:
        kind = token.token_type if token.token_type.lower() != "bearer" else "Bearer"
        return {"Authorization": f"{kind} {self._value(token)}"}

    def _usable(self, token: Token | None, leeway: float = 0) -> bool:
        if token is None or token.expired(self._clock(), leeway):
            return False
        return not (self._refused and token.access_token == self._rejected)

    def _leeway(self, token: Token) -> float:
        if token.expires_at is None:
            return 0
        return min(5.0, 0.1 * max(0.0, token.expires_at - token.obtained_at))

    # the Authenticator protocol

    async def start(self) -> None:
        with contextlib.suppress(Exception):
            self._load()
        if self._task is None:
            self._task = asyncio.create_task(self._keep_fresh())

    async def close(self) -> None:
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        if self._inflight and not self._inflight.done():
            # let it save a rotated refresh token before we go
            await asyncio.wait([self._inflight], timeout=_CLOSE_TIMEOUT)
            self._inflight.cancel()
        if self._unsaved:
            with contextlib.suppress(Exception):
                await self._save_pending()

    async def headers(self) -> dict[str, str]:
        self._load()
        if self._unsaved and not self._task and self._monotonic() >= self._save_at:
            with contextlib.suppress(Exception):
                await self._save_pending()
        token = self._token
        if token is not None and self._usable(token, self._leeway(token)):
            return self._headers_for(token)
        try:
            await self._refresh(token)
        except (ProviderUnavailable, SignInRequired):
            if not self._usable(self._token):
                raise
        except AuthError as error:
            if not self._usable(self._token):
                raise SignInRequired(f"{error}; {self._sign_in_message()}") from None
        if self._token is None or not self._usable(self._token):
            raise SignInRequired(self._sign_in_message())
        return self._headers_for(self._token)

    async def rejected(self, used: dict[str, str]) -> bool:
        try:
            self._load()
            token = self._token
            if token is None:
                return False
            if used != self._headers_for(token):
                return True
            running = self._inflight is not None and not self._inflight.done()
            if not running and self._monotonic() - self._forced_at < self.forced_interval:
                return False
            client = self._config()[0].flow == "client_credentials"
            if not self._exists():
                return False
            disk = self._disk_token(self.store.secrets(self.slug).token)
            if _same(disk, token) and not client and not token.refresh_token:
                return False
            self._forced_at = self._monotonic()
            self._rejected = token.access_token
            await self._refresh(token, force=True)
        except SignInRequired:
            return True  # headers() now raises, and the client is told to sign in
        except AuthError:
            return self._refused is not None
        return self._token is not None and self._headers_for(self._token) != used

    def credentials(self) -> list[str]:
        token = self._token
        held = [self._client_secret]
        if token:
            held += [token.access_token, token.refresh_token, token.id_token]
        return [value for value in held if value]

    def status(self) -> AuthStatus:
        try:
            self._load()
            oauth = self._config()[0]
        except Exception:
            return AuthStatus(AuthState.SIGN_IN, "the profile or its secrets cannot be read")
        token = self._token
        client = oauth.flow == "client_credentials"
        refreshing = self._inflight is not None and not self._inflight.done()
        if token is None:
            if refreshing:
                return AuthStatus(AuthState.REFRESHING, "getting a token")
            if client and not self._refused:
                return AuthStatus(AuthState.READY, self._problem or "no token yet")
            return AuthStatus(AuthState.SIGN_IN, self._sign_in_message())
        now = self._clock()
        dead = self._refused is not None or (
            not client and token.expired(now) and not token.refreshable(now)
        )
        if refreshing:
            state, detail = AuthState.REFRESHING, "refreshing the token"
        elif dead:
            state, detail = AuthState.SIGN_IN, self._sign_in_message()
        else:
            state = AuthState.READY
            detail = f"refresh failed, will retry: {self._problem}" if self._problem else ""
        payload = claims(token.id_token) or claims(token.access_token)
        user = next(
            (str(payload[k]) for k in ("preferred_username", "email", "sub") if payload.get(k)),
            "",
        )
        return AuthStatus(
            state,
            detail,
            obtained_at=token.obtained_at,
            expires_at=token.expires_at,
            signed_in_at=token.signed_in_at,
            refresh_expires_at=token.refresh_expires_at,
            user=clean(user, 100),
        )

    # other processes

    def reload(self, secrets: Secrets) -> None:
        """The secrets file changed: take up a new sign-in, a new token or a sign-out."""
        if self._loaded and secrets.client_secret != self._client_secret:
            # what was refused with the old secret is worth asking again, now
            self._refused = None
            self._problem = ""
            self._failures = 0
            self._retry_at = self._not_before = float("-inf")
        self._client_secret = secrets.client_secret
        token = self._disk_token(secrets.token)
        changed = not self._loaded or not _same(self._token, token)
        self._loaded = True
        if changed:
            had = self._token
            self._adopt(token)
            if token:
                self._notify("signed in" if had is None else "token updated")
            elif had:
                self._notify("signed out")
        self.wake()

    def wake(self) -> None:
        """Make the background task look at the time again."""
        self._wake.set()

    def _adopt(self, token: Token | None) -> None:
        self._token = token
        self._problem = ""
        self._refused = None
        self._rejected = ""
        self._failures = 0
        self._retry_at = float("-inf")
        self._told = False
        self._unsaved = self._replaced = None
        self._save_failures = 0

    # saving

    def _disk_token(self, disk: Token | None) -> Token | None:
        """What the file's token stands for: never one older than a token not yet written."""
        ours = self._unsaved
        if ours is None or disk is None:
            return disk
        older = disk.signed_in_at == ours.signed_in_at and disk.obtained_at < ours.obtained_at
        return ours if older or _same(disk, self._replaced) else disk

    def _write_unsaved(self) -> None:
        """Try to write the token held in memory. The file lock must be held."""
        try:
            _save(self.store, self.slug, self._unsaved)
        except Exception as error:
            self._save_failures += 1
            self._save_at = self._monotonic() + self._backoff(self._save_failures)
            if self._save_failures == 1:
                self._notify(
                    f"the new token could not be saved ({type(error).__name__}), will keep trying"
                )
        else:
            if self._save_failures:
                self._notify("token saved")
            self._unsaved = self._replaced = None
            self._save_failures = 0

    async def _save_pending(self) -> None:
        async with secrets_locked(self.store, self.slug):
            if self._unsaved is None:
                return
            if not self._exists():
                self._adopt(None)
                return
            newest = self._disk_token(self.store.secrets(self.slug).token)
            if newest is self._unsaved:
                self._write_unsaved()
            else:
                self._adopt(newest)

    # refreshing

    async def _refresh(self, stale: Token | None, *, force: bool = False) -> None:
        """Replace `stale`, once however many callers ask."""
        if not _same(self._token, stale) and self._usable(self._token):
            return
        if self._inflight is None or self._inflight.done():
            self._inflight = asyncio.create_task(self._refresh_locked(force))
            self._inflight.add_done_callback(lambda t: t.cancelled() or t.exception())
        # shielded: a client going away must not lose a rotated refresh token
        await asyncio.shield(self._inflight)

    async def _refresh_locked(self, force: bool) -> None:
        try:
            async with secrets_locked(self.store, self.slug):
                await self._renew(force)
        except ProviderUnavailable as error:
            self._problem = str(error)
            self._failures += 1
            self._retry_at = self._monotonic() + self._backoff(self._failures)
            raise
        finally:
            self.wake()

    async def _renew(self, force: bool) -> None:
        oauth, backend = self._config()
        client = oauth.flow == "client_credentials"
        # a second go only if another process replaced the refresh token under us
        for attempt in range(2):
            if not self._exists():
                self._adopt(None)
                raise SignInRequired(f"{self.slug} has been deleted")
            secrets = self.store.secrets(self.slug)
            self._client_secret = secrets.client_secret
            on_disk, now = secrets.token, self._clock()
            disk = self._disk_token(on_disk)
            if disk is None and not client:
                if self._token is not None:
                    self._adopt(None)
                    self._notify("signed out")
                raise SignInRequired(self._sign_in_message())
            if disk is not None and not _same(disk, self._token):
                self._adopt(disk)
                if not disk.expired(now):
                    self._notify("token updated")
                    return
            if not client:
                assert disk is not None  # noqa: S101
                if (disk.refresh_token, secrets.client_secret) == self._refused:
                    raise SignInRequired(self._sign_in_message())
                # Only a missing refresh token is final. That one has expired is what our
                # clock says, which may be wrong: the provider decides.
                if not disk.refresh_token:
                    self._problem = "the session cannot be refreshed"
                    if not force and not disk.expired(now):
                        return
                    if not self._told:
                        self._told = True
                        self._notify(f"sign-in needed: {self._problem}")
                    raise SignInRequired(self._sign_in_message())
            try:
                token = await self._request(oauth, backend, secrets.client_secret, disk)
            except TokenRequestError as error:
                latest = self.store.secrets(self.slug).token if self._exists() else None
                if attempt == 0 and latest is not None and not _same(latest, on_disk):
                    continue
                self._refuse(error, disk, secrets.client_secret)
                raise SignInRequired(self._sign_in_message()) from None
            # it may have been deleted, or signed in again, while we were asking
            if not self._exists():
                self._adopt(None)
                raise SignInRequired(f"{self.slug} has been deleted")
            latest = self.store.secrets(self.slug).token
            if not _same(latest, on_disk):
                self._adopt(latest)
                return
            # memory first: the old refresh token is spent, whether or not the write works
            self._adopt(token)
            self._unsaved, self._replaced = token, on_disk
            self._write_unsaved()
            if token.expired(self._clock()):
                self._problem = "the provider did not renew the token"
                self._retry_at = self._monotonic() + self.max_backoff
                raise SignInRequired(self._sign_in_message())
            self._notify("token refreshed" if disk else "token obtained")
            return

    def _refuse(self, error: TokenRequestError, disk: Token | None, client_secret: str) -> None:
        self._problem = str(error)
        self._refused = (disk.refresh_token if disk else "", client_secret)
        if disk and error.code == "invalid_grant" and disk.refresh_token and self._exists():
            # it is dead for good: say so to every process that reads the file
            disk = disk.model_copy(update={"refresh_token": ""})
            self._unsaved = self._replaced = None
            with contextlib.suppress(Exception):
                _save(self.store, self.slug, disk)
            self._token = disk
            self._refused = ("", client_secret)
        self._notify(f"sign-in needed: {error}")

    async def _request(
        self, oauth: OAuth, backend: Backend, client_secret: str, previous: Token | None
    ) -> Token:
        if self._found is None:
            try:
                self._found = await endpoints(oauth, backend, self.route)
            except AuthError as error:
                raise ProviderUnavailable(str(error)) from None
        if oauth.flow == "client_credentials":
            form = {"grant_type": "client_credentials"}
            if oauth.scopes and oauth.scopes != ["openid"]:
                form["scope"] = " ".join(oauth.scopes)
            if oauth.audience:
                form["audience"] = oauth.audience
            previous = None
        else:
            assert previous is not None  # noqa: S101
            form = {"grant_type": "refresh_token", "refresh_token": previous.refresh_token}
        now = self._clock()
        data = await request_token(self._found, oauth, backend, client_secret, form, self.route)
        return token_from_response(data, oauth, now, previous)

    # in the background

    def _due(self) -> float | None:
        """When to refresh without being asked; None: not until something changes."""
        oauth = self._config()[0]
        token = self._token
        if oauth.flow == "client_credentials":
            if token is None:
                return None if self._refused else 0.0
        elif token is None or not token.refresh_token or self._refused:
            return None
        times = []
        for expires_at in (token.expires_at, token.refresh_expires_at):
            if expires_at is not None:
                lifetime = max(0.0, expires_at - token.obtained_at)
                times.append(expires_at - min(60.0, 0.2 * lifetime))
        return min(times) if times else None

    async def _keep_fresh(self) -> None:
        while True:
            self._wake.clear()
            try:
                self._load()
                due = self._due()
            except Exception:
                due = None
            now = self._monotonic()
            waits = []
            if due is not None:
                # deadlines are absolute, so that sleeping in slices cannot push them back
                waits.append(
                    max(due - self._clock(), self._retry_at - now, self._not_before - now, 0.0)
                )
            if self._unsaved is not None:
                waits.append(max(self._save_at - now, 0.0))
            delay = min(waits, default=None)
            if delay is None or delay > 0:
                # never sleep long: the wall clock jumps when a laptop wakes up
                with contextlib.suppress(TimeoutError):
                    async with asyncio.timeout(None if delay is None else min(delay, 30.0)):
                        await self._wake.wait()
                continue
            try:
                if self._unsaved is not None and self._save_at <= now:
                    await self._save_pending()
                    continue
                self._not_before = now + self.min_interval
                await self._refresh(self._token)
            except Exception as error:
                # recorded by the refresh itself; only the unexpected needs a note
                if not isinstance(error, (AuthError, SignInRequired)):
                    self._problem = type(error).__name__
                    self._failures += 1
                    self._retry_at = self._monotonic() + self._backoff(self._failures)
                    self._save_at = self._retry_at


# -- signing out -------------------------------------------------------------------------------


async def _revoke(
    oauth: OAuth, backend: Backend, client_secret: str, token: Token, route: Route | None
) -> bool:
    found = await endpoints(oauth, backend, route)
    requests: list[tuple[str, dict[str, str]]] = []
    if found.revocation_url:
        for name, value in (
            ("refresh_token", token.refresh_token),
            ("access_token", token.access_token),
        ):
            if value:
                requests.append((found.revocation_url, {"token": value, "token_type_hint": name}))
    elif found.end_session_url and token.refresh_token:
        # Keycloak and friends end the session on a POST of the refresh token
        requests.append((found.end_session_url, {"refresh_token": token.refresh_token}))
    done = bool(requests)
    async with net.json_session(backend, route) as session:
        for url, form in requests:
            headers = client_auth(found, oauth, client_secret, form)
            async with session.post(
                url,
                data=form,
                headers=headers,
                proxy=net.proxy_for_session(session, url),
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as response:
                done = done and response.status < 300
    return done


async def logout(slug: str, store: Store, tunnels: TunnelPool | None = None) -> bool:
    """Forget the token, revoking it first when possible. True if the provider confirmed."""
    profile = store.load(slug)
    revoked = False
    async with secrets_locked(store, slug):
        if not store.home.profile_file(slug).is_file():
            return False
        secrets = store.secrets(slug)
        if secrets.token is None:
            return False
        if profile.oauth is not None:
            # signing out locally must work whatever the provider does
            with contextlib.suppress(Exception):
                async with sign_in_route(slug, store, tunnels) as route:
                    revoked = await _revoke(
                        profile.oauth,
                        profile.backend,
                        secrets.client_secret,
                        secrets.token,
                        route,
                    )
        _save(store, slug, None)
    return revoked

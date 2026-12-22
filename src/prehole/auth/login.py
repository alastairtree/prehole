"""Signing in: authorization code with PKCE through the browser, or client credentials."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import errno
import hashlib
import hmac
import logging
import secrets
import socket
import threading
import time
import webbrowser
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Self
from urllib.parse import parse_qs, urlencode, urlsplit

from aiohttp import web

from prehole.auth import pages
from prehole.auth.discovery import AuthError, Endpoints, clean, endpoints
from prehole.auth.oauth import (
    claims,
    explain_error,
    request_token,
    secrets_locked,
    token_from_response,
)
from prehole.profile import Backend, OAuth
from prehole.secrets import Secrets, Token
from prehole.store import Store
from prehole.tunnel import TunnelPool
from prehole.tunnel.connector import Route
from prehole.tunnel.signin import sign_in_route

_OPEN_TIMEOUT = 1.0

# aiohttp logs requests it cannot parse, and a callback's address holds the code
_quiet = logging.getLogger("prehole.auth.callback")
_quiet.addHandler(logging.NullHandler())
_quiet.propagate = False


def _equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8", "replace"), b.encode("utf-8", "replace"))


def _listening_socket(family: socket.AddressFamily, host: str, port: int) -> socket.socket:
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):  # Windows lets others share a port otherwise
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
    except OSError:
        sock.close()
        raise
    return sock


def _bind(oauth: OAuth) -> list[socket.socket]:
    """Loopback sockets for the redirect; "localhost" gets ::1 too when the machine has it."""
    port = oauth.redirect_port
    bound: list[socket.socket] = []
    try:
        bound.append(_listening_socket(socket.AF_INET, "127.0.0.1", port))
        if oauth.redirect_host == "localhost":
            try:
                bound.append(_listening_socket(socket.AF_INET6, "::1", bound[0].getsockname()[1]))
            except OSError as error:
                if error.errno == errno.EADDRINUSE:  # someone else would get the browser
                    raise
    except OSError as error:
        for sock in bound:
            sock.close()
        if error.errno in (errno.EADDRINUSE, errno.EACCES, 10013, 10048):
            raise AuthError(
                f"cannot listen on port {port} for the sign-in: it is in use (another login "
                "still waiting?). Stop that, or set oauth.redirect_port and register the new "
                "redirect URI with the provider"
            ) from None
        raise AuthError(f"cannot listen on port {port} for the sign-in: {error}") from None
    return bound


class LoginFlow:
    """One sign-in through a browser: start(), then wait() (or submit() what was pasted)."""

    def __init__(
        self,
        slug: str,
        store: Store,
        *,
        open_browser: Callable[[str], bool] | None = None,
        tunnels: TunnelPool | None = None,
    ) -> None:
        self.slug = slug
        self.store = store
        self._tunnels = tunnels
        self._held: AbstractAsyncContextManager[Route | None] | None = None
        self._route: Route | None = None
        self.authorize_url = ""
        self.redirect_uri = ""
        self.browser_opened = False
        self._open_browser = open_browser or webbrowser.open
        self._oauth: OAuth
        self._backend: Backend
        self._found: Endpoints
        self._client_secret = ""
        self._state = secrets.token_urlsafe(32)
        self._nonce = secrets.token_urlsafe(32)
        self._verifier = secrets.token_urlsafe(64)
        self._runner: web.AppRunner | None = None
        self._result: asyncio.Future[Token] | None = None
        self._exchange: asyncio.Task[Token] | None = None
        self._hosts: set[str] = set()

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    async def start(self) -> str:
        """Listen for the browser coming back and return the address it should visit."""
        if self.authorize_url:
            return self.authorize_url
        profile = self.store.load(self.slug)
        if profile.oauth is None:
            raise AuthError(f"{self.slug} has no OAuth sign-in configured")
        if profile.oauth.flow != "browser":
            raise AuthError(f"{self.slug} signs in with client credentials, not a browser")
        self._oauth, self._backend = profile.oauth, profile.backend
        self._client_secret = self.store.secrets(self.slug).client_secret
        try:
            # the token is asked for through the tunnel, if at all; the browser stays here
            held = sign_in_route(self.slug, self.store, self._tunnels)
            self._route = await held.__aenter__()
            self._held = held
            self._found = await endpoints(self._oauth, self._backend, self._route)
            return await self._serve()
        except BaseException:  # cancelled, too: never leave the port open
            await self.close()
            raise

    async def _serve(self) -> str:
        port = await self._listen()
        oauth = self._oauth
        self.redirect_uri = f"http://{oauth.redirect_host}:{port}{oauth.redirect_path}"
        self._hosts = {f"{h}:{port}" for h in ("127.0.0.1", "localhost", "[::1]")}
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self._verifier.encode()).digest())
        query = {
            **oauth.extra_params,
            "response_type": "code",
            "client_id": oauth.client_id,
            "redirect_uri": self.redirect_uri,
            "state": self._state,
            "code_challenge": challenge.rstrip(b"=").decode(),
            "code_challenge_method": "S256",
        }
        if oauth.scopes:
            query["scope"] = " ".join(oauth.scopes)
        if "openid" in oauth.scopes:
            query["nonce"] = self._nonce
        if oauth.audience:
            query["audience"] = oauth.audience
        joiner = "&" if "?" in self._found.authorize_url else "?"
        self.authorize_url = f"{self._found.authorize_url}{joiner}{urlencode(query)}"
        self._result = asyncio.get_running_loop().create_future()
        self._result.add_done_callback(lambda f: f.cancelled() or f.exception())

        await self._launch()
        return self.authorize_url

    async def _launch(self) -> None:
        """Open the browser from a thread that nothing waits for, at exit either."""
        loop = asyncio.get_running_loop()
        opened: asyncio.Future[bool] = loop.create_future()

        def answer(result: bool) -> None:
            if not opened.done():
                opened.set_result(result)

        def run(url: str) -> None:
            try:
                result = bool(self._open_browser(url))
            except Exception:
                result = False
            with contextlib.suppress(RuntimeError):  # the loop has gone
                loop.call_soon_threadsafe(answer, result)

        threading.Thread(target=run, args=(self.authorize_url,), daemon=True).start()
        # a console browser does not return until it is closed
        done, _ = await asyncio.wait([opened], timeout=_OPEN_TIMEOUT)
        self.browser_opened = bool(done) and opened.result()

    async def _listen(self) -> int:
        sockets = _bind(self._oauth)
        port = sockets[0].getsockname()[1]
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", self._callback)
        self._runner = web.AppRunner(app, access_log=None, logger=_quiet, shutdown_timeout=5)
        await self._runner.setup()
        for sock in sockets:
            await web.SockSite(self._runner, sock).start()
        return port

    async def _callback(self, request: web.Request) -> web.StreamResponse:
        if request.host.lower() not in self._hosts:
            return pages.error_page("This address is not the one sign-in uses.", status=421)
        if request.method != "GET" or request.path != self._oauth.redirect_path:
            return pages.error_page("There is nothing here.", status=404)
        query = {name: request.query[name] for name in request.query}
        if not _equal(query.get("state", ""), self._state):
            return pages.error_page("This is not the sign-in prehole is waiting for.")
        if "code" not in query and "error" not in query:
            return pages.error_page("The address has no authorization code.")
        if self._exchange is not None:
            return pages.error_page("This sign-in has already been handled.", status=409)
        self._exchange = asyncio.create_task(self._redeem(query))
        response: web.Response
        try:
            token = await asyncio.shield(self._exchange)
        except AuthError as error:
            response, outcome = pages.error_page(str(error)), error
        except Exception as error:
            outcome = AuthError(f"the sign-in failed ({type(error).__name__})")
            response = pages.error_page(str(outcome), status=500)
        else:
            response, outcome = pages.success_page(), token
        # tell whoever is waiting only once the browser has its page
        try:
            await response.prepare(request)
            await response.write_eof()
        finally:
            self._finish(outcome)
        return response

    def _finish(self, outcome: Token | Exception) -> None:
        if self._result is None or self._result.done():
            return
        if isinstance(outcome, Token):
            self._result.set_result(outcome)
        else:
            self._result.set_exception(outcome)

    async def _redeem(self, query: dict[str, str]) -> Token:
        """Turn the provider's answer into a token."""
        issuer = self._found.issuer or self._oauth.issuer
        if "iss" in query:
            if issuer and query["iss"].rstrip("/") != issuer.rstrip("/"):
                raise AuthError("the answer came from a different provider than the one asked")
        elif self._found.iss_parameter_supported and "error" not in query:
            raise AuthError("the answer did not say which provider it came from")
        if "error" in query:
            code = clean(query["error"], 60)
            description = clean(query.get("error_description", ""))
            raise AuthError(explain_error(code, description, self._oauth))
        now = time.time()
        data = await request_token(
            self._found,
            self._oauth,
            self._backend,
            self._client_secret,
            {
                "grant_type": "authorization_code",
                "code": query["code"],
                "redirect_uri": self.redirect_uri,
                "code_verifier": self._verifier,
            },
            self._route,
        )
        token = token_from_response(data, self._oauth, now)
        checked = "openid" in self._oauth.scopes and token.id_token
        if checked and not _equal(str(claims(token.id_token).get("nonce", "")), self._nonce):
            raise AuthError("the provider's id_token is not for this sign-in (wrong nonce)")
        return token

    async def wait(self, timeout: float = 300) -> Token:
        """The token, once the browser has come back."""
        if self._result is None:
            raise AuthError("the sign-in has not been started")
        try:
            return await asyncio.wait_for(asyncio.shield(self._result), timeout)
        except TimeoutError:
            raise AuthError("nobody finished signing in: timed out") from None

    async def submit(self, pasted: str) -> None:
        """Finish with the address a browser on another machine ended up on."""
        if self._result is None:
            raise AuthError("the sign-in has not been started")
        text = pasted.strip()
        parts = urlsplit(text)
        raw = parts.query or (text.lstrip("?") if "=" in text and not parts.scheme else "")
        query = {name: values[0] for name, values in parse_qs(raw).items()}
        if not _equal(query.get("state", ""), self._state) or not (
            "code" in query or "error" in query
        ):
            raise AuthError(
                "that is not the address this sign-in ends on: paste all of the address the "
                f"browser ended up on, starting {self.redirect_uri}?"
            )
        if self._exchange is None:
            self._exchange = asyncio.create_task(self._redeem(query))
        try:
            token = await asyncio.shield(self._exchange)
        except AuthError as error:
            self._finish(error)
            raise
        self._finish(token)

    async def close(self) -> None:
        if self._runner:
            await self._runner.cleanup()
            self._runner = None
        if self._exchange and not self._exchange.done():
            self._exchange.cancel()
        if self._exchange and self._exchange.done() and not self._exchange.cancelled():
            self._exchange.exception()
        if self._result and not self._result.done():
            self._result.cancel()
        held, self._held = self._held, None
        if held is not None:
            await held.__aexit__(None, None, None)


async def _client_token(
    oauth: OAuth, backend: Backend, client_secret: str, route: Route | None
) -> Token:
    if not client_secret:
        raise AuthError("client credentials need a client secret: none is set for this profile")
    found = await endpoints(oauth, backend, route)
    form = {"grant_type": "client_credentials"}
    if oauth.scopes and oauth.scopes != ["openid"]:
        form["scope"] = " ".join(oauth.scopes)
    if oauth.audience:
        form["audience"] = oauth.audience
    now = time.time()
    data = await request_token(found, oauth, backend, client_secret, form, route)
    return token_from_response(data, oauth, now)


async def login(
    slug: str,
    store: Store,
    *,
    open_browser: Callable[[str], bool] | None = None,
    on_url: Callable[[str], None] | None = None,
    timeout: float = 300,
    tunnels: TunnelPool | None = None,
) -> Token:
    """Sign in, save the token and return it. `on_url` gets the address to show the person."""
    profile = store.load(slug)
    oauth = profile.oauth
    if oauth is None:
        raise AuthError(f"{slug} has no OAuth sign-in configured")
    if oauth.flow == "client_credentials":
        secret = store.secrets(slug).client_secret
        async with sign_in_route(slug, store, tunnels) as route:
            token = await _client_token(oauth, profile.backend, secret, route)
    else:
        async with LoginFlow(slug, store, open_browser=open_browser, tunnels=tunnels) as flow:
            if on_url:
                on_url(flow.authorize_url)
            token = await flow.wait(timeout)

    await save_login(slug, store, token)
    return token


async def save_login(slug: str, store: Store, token: Token) -> None:
    """Keep the token of a new sign-in, unless the profile has been deleted meanwhile."""

    def keep(current: Secrets) -> None:
        current.token = token

    async with secrets_locked(store, slug):
        if not store.home.profile_file(slug).is_file():
            raise AuthError(f"{slug} was deleted while signing in")
        store.update_secrets(slug, keep)


__all__ = ["AuthError", "LoginFlow", "login", "save_login"]

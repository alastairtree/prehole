"""Relaying a websocket between a client and the backend."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable
from dataclasses import dataclass, field

import aiohttp
from aiohttp import WSCloseCode, WSMsgType, web

from ..auth.base import Authenticator, SignInRequired
from ..auth.oauth import ProviderUnavailable
from ..net import proxy_for_session
from ..tunnel import Lease
from . import replies
from .events import EventKind, Verdict
from .exchange import Config, Tracked
from .forward import describe, prepare_response, tunnel_trouble, unfit
from .headers import UnresolvedPlaceholder, mask_text
from .localauth import check_headers, first_message
from .policy import BadPath
from .rewrite import Masker
from .signing import Signed, backend_url, shown_url, sign, sign_failure

FIRST_MESSAGE_TIMEOUT = 10.0
_CLOSE_TIMEOUT = 2.0
_MAX_MESSAGE = 64 * 1024 * 1024
_UNSENDABLE = (0, 1005, 1006, 1015)  # close codes that may not appear on the wire
# aiohttp warns about subprotocols that do not match; a proxy must not write on the terminal
logging.getLogger("aiohttp.websocket").addHandler(logging.NullHandler())


class Redirected(Exception):
    """The backend answered a websocket handshake with a redirect, which is never followed."""

    def __init__(self, response: aiohttp.ClientResponse) -> None:
        super().__init__("redirected")
        self.status = response.status
        self.headers = response.headers


def refuse_redirects() -> aiohttp.TraceConfig:
    """`ws_connect` cannot be told not to follow redirects, so stop it when it tries."""

    async def stop(session, context, params: aiohttp.TraceRequestRedirectParams) -> None:
        params.response.close()
        raise Redirected(params.response)

    trace = aiohttp.TraceConfig()
    trace.on_request_redirect.append(stop)
    trace.freeze()
    return trace


class _ClientSocket(web.WebSocketResponse):
    async def _prepare_headers(self) -> None:
        await super()._prepare_headers()
        self.headers.popall("Server", None)


def is_websocket(request: web.BaseRequest) -> bool:
    connection = request.headers.get("Connection", "").lower()
    return (
        request.method == "GET"
        and request.headers.get("Upgrade", "").strip().lower() == "websocket"
        and "upgrade" in (token.strip() for token in connection.split(","))
    )


@dataclass
class _Backend:
    socket: aiohttp.ClientWebSocketResponse
    signed: Signed


@dataclass
class WebsocketRelay:
    slug: str
    config: Config
    authenticator: Authenticator
    session: aiohttp.ClientSession
    request: web.BaseRequest
    tracked: Tracked
    target: str
    scheme: str
    message_auth: bool  # the client has yet to sign in, with its first message
    current: Callable[[], Config]  # the settings now, which may have changed since the start
    open_sockets: set[WebsocketRelay]  # where the server finds those it may have to close
    revoked: asyncio.Event = field(default_factory=asyncio.Event)
    _signed_in_with: str | bytes = ""
    _masker: Masker | None = None
    tunnel: Lease | None = None
    mark: int = 0  # the tunnel's, when the socket was opened

    __hash__ = object.__hash__

    def allowed(self, config: Config) -> bool:
        """Whether the handshake, and the sign-in, would still be let through."""
        auth, secrets = config.profile.local_auth, config.secrets
        if self.message_auth and auth.mode != "none":
            signed_in = (
                auth.websocket_message and first_message(self._signed_in_with, auth, secrets)[0]
            )
        else:
            signed_in = check_headers(self.request.headers, auth, secrets)
        path = self.target.partition("?")[0]
        try:
            return signed_in and config.policy.decide("WS", path, self.request.headers).allowed
        except BadPath:
            return False

    async def run(self) -> web.StreamResponse:
        try:
            return await self._run()
        finally:
            self.open_sockets.discard(self)

    def _watch(self) -> None:
        """From now on a change of settings can close this socket."""
        self.open_sockets.add(self)
        if self.current() is not self.config and not self.allowed(self.current()):
            self.revoked.set()

    async def _run(self) -> web.StreamResponse:
        offered = [
            name.strip()
            for value in self.request.headers.getall("Sec-WebSocket-Protocol", [])
            for name in value.split(",")
            if name.strip()
        ]
        if not _ClientSocket(protocols=offered).can_prepare(self.request).ok:
            self.tracked.note("not a valid websocket handshake", Verdict.ERROR)
            return replies.error(400, "bad_request", "Not a valid websocket handshake")
        if self.message_auth:
            return await self._sign_in_then_connect(offered)
        backend = await self._connect(offered)
        if isinstance(backend, web.Response):
            return backend
        try:
            chosen = backend.socket.protocol
            client = await self._accept([chosen] if chosen else [])
            self._watch()
            await self._relay(client, backend.socket, first=True)
            return client
        finally:
            await _hang_up(backend.socket)

    async def _accept(self, protocols: list[str]) -> _ClientSocket:
        client = _ClientSocket(
            protocols=protocols,
            autoclose=False,
            max_msg_size=_MAX_MESSAGE,
            timeout=_CLOSE_TIMEOUT,
        )
        await client.prepare(self.request)
        self.tracked.responded(101, "Switching Protocols", client.headers)
        return client

    async def _sign_in_then_connect(self, offered: list[str]) -> web.StreamResponse:
        client = await self._accept(offered[:1])
        config = self.config
        signed_in, data = False, ""
        with contextlib.suppress(TimeoutError):
            message = await client.receive(timeout=FIRST_MESSAGE_TIMEOUT)
            if message.type in (WSMsgType.TEXT, WSMsgType.BINARY):
                signed_in, data = first_message(
                    message.data, config.profile.local_auth, config.secrets
                )
        if not signed_in:
            self.tracked.note("no valid credential in the first message", Verdict.UNAUTHORIZED)
            await _close(client, WSCloseCode.POLICY_VIOLATION, "authentication required")
            return client
        self._signed_in_with = message.data
        self.tracked.ex.user = config.secrets.local_user
        self._watch()
        self.tracked.emit(EventKind.RESPONDED)
        backend = await self._connect(offered)
        if isinstance(backend, web.Response):
            await _close(client, WSCloseCode.INTERNAL_ERROR, self.tracked.ex.note[:100])
            return client
        try:
            await self._send(backend.socket, data, from_client=True)
            await self._relay(client, backend.socket, first=False)
        finally:
            await _hang_up(backend.socket)
        return client

    async def _connect(self, offered: list[str]) -> _Backend | web.Response:
        if self.tunnel is not None:
            self.mark = self.tunnel.mark()
        try:
            signed = await self._sign()
            self.tracked.ex.backend_url = shown_url(self.config, self.target, self.tracked)
            try:
                socket = await self._dial(signed, offered)
            except aiohttp.WSServerHandshakeError as error:
                if error.status != 401 or not await self.authenticator.rejected(signed.auth):
                    raise
                signed = await self._sign()
                self.tracked.ex.retried = True
                socket = await self._dial(signed, offered)
        except (SignInRequired, UnresolvedPlaceholder, ProviderUnavailable) as error:
            return sign_failure(error, self.slug, self.tracked)
        except Redirected as redirect:
            return self._refused(redirect.status, redirect.headers, signed)
        except aiohttp.WSServerHandshakeError as error:
            if error.status >= 300 and error.headers is not None:
                return self._refused(error.status, error.headers, signed)
            self.tracked.note("the backend did not open a websocket", Verdict.ERROR)
            return replies.error(502, "backend_unreachable", self.tracked.ex.note)
        except TimeoutError:
            self.tracked.note("timed out connecting to the backend", Verdict.ERROR)
            return replies.error(504, "backend_timeout", self.tracked.ex.note)
        except (aiohttp.ClientError, OSError, ValueError) as error:
            if lost := tunnel_trouble(error, self.tunnel, self.mark):
                self.tracked.note(lost.message, Verdict.ERROR)
                return replies.error(502, lost.code, lost.message)
            self.tracked.note(describe(error), Verdict.ERROR)
            return replies.error(502, "backend_unreachable", self.tracked.ex.note)
        if self.config.profile.backend.mask_credentials:
            self._masker = Masker(signed.added)
        return _Backend(socket, signed)

    async def _sign(self) -> Signed:
        signed = await sign(self.authenticator, self.config, self.request, self.tracked)
        for name in [n for n in signed.headers if n.lower().startswith("sec-websocket-")]:
            signed.headers.popall(name, None)
        signed.headers.popall("Content-Length", None)
        return signed

    async def _dial(self, signed: Signed, offered: list[str]) -> aiohttp.ClientWebSocketResponse:
        return await self.session.ws_connect(
            backend_url(self.config, self.target),
            headers=signed.headers,
            protocols=offered,
            autoclose=False,
            max_msg_size=_MAX_MESSAGE,
            timeout=aiohttp.ClientWSTimeout(ws_close=_CLOSE_TIMEOUT),  # ty: ignore[unknown-argument]
            proxy=proxy_for_session(self.session, self.config.profile.url),
        )

    def _refused(self, status: int, received, signed: Signed) -> web.Response:
        """The backend's own refusal of the handshake, passed on without its body."""
        if problem := unfit("", received):
            self.tracked.note(problem, Verdict.ERROR)
            return replies.error(502, "bad_response", problem)
        headers, _ = prepare_response(
            self.config, self.request, self.scheme, status, received, signed.added
        )
        for name in ("Content-Length", "Content-Encoding", "Content-Type"):
            headers.popall(name, None)
        self.tracked.note("the backend refused the websocket")
        self.tracked.responded(status, "", headers)
        return replies.OwnResponse(status=status, headers=headers)

    async def _send(
        self,
        sink: aiohttp.ClientWebSocketResponse | web.WebSocketResponse,
        data: str | bytes,
        *,
        from_client: bool,
    ) -> None:
        raw = data.encode("utf-8", "replace") if isinstance(data, str) else data
        ex = self.tracked.ex
        body = ex.request_body if from_client else ex.response_body
        shown = data if isinstance(data, str) else data.decode("utf-8", "surrogateescape")
        shown = mask_text(shown, self.tracked.secrets).encode("utf-8", "surrogateescape")
        room = body.limit - len(body.data)
        body.size += len(raw)
        if room > 0:
            body.data += (shown + b"\n")[:room]
        if from_client:
            ex.messages_in += 1
        else:
            ex.messages_out += 1
        if isinstance(data, str):
            await sink.send_str(data)
        else:
            await sink.send_bytes(data)

    async def _pump(self, source, sink, *, from_client: bool, first: bool) -> aiohttp.WSMessage:
        """Pass messages one way until something other than a message arrives."""
        while True:
            message = await source.receive()
            if message.type not in (WSMsgType.TEXT, WSMsgType.BINARY):
                return message
            data = message.data
            if not from_client and self._masker:
                data = _masked(self._masker, data)
            if first:
                first = False
                _, data = first_message(data, self.config.profile.local_auth, self.config.secrets)
            try:
                await self._send(sink, data, from_client=from_client)
            except ConnectionError:
                return aiohttp.WSMessage(WSMsgType.CLOSED, None, None)

    async def _relay(
        self,
        client: web.WebSocketResponse,
        backend: aiohttp.ClientWebSocketResponse,
        *,
        first: bool,
    ) -> None:
        up = asyncio.create_task(self._pump(client, backend, from_client=True, first=first))
        down = asyncio.create_task(self._pump(backend, client, from_client=False, first=False))
        revoked = asyncio.create_task(self.revoked.wait())
        try:
            done, _ = await asyncio.wait((up, down, revoked), return_when=asyncio.FIRST_COMPLETED)
            if revoked in done:
                self.tracked.note("closed: no longer allowed", Verdict.DENIED)
                why = "no longer allowed by prehole"
                await asyncio.gather(
                    _close(client, WSCloseCode.POLICY_VIOLATION, why),
                    _close(backend, WSCloseCode.POLICY_VIOLATION, why),
                )
                await asyncio.wait((up, down), timeout=_CLOSE_TIMEOUT)
                return
            from_client = up in done
            message = (up if from_client else down).result()
            source, sink = (client, backend) if from_client else (backend, client)
            if message.type is WSMsgType.CLOSE:
                code = message.data if message.data not in _UNSENDABLE else WSCloseCode.OK
                await _close(sink, code, message.extra or "")
                await _close(source, code)
            elif message.type is WSMsgType.ERROR:
                self.tracked.note(f"websocket error: {type(message.data).__name__}", Verdict.ERROR)
                await _close(sink, getattr(message.data, "code", WSCloseCode.INTERNAL_ERROR))
            elif from_client:
                self.tracked.note("client disconnected")
                await _close(backend, WSCloseCode.GOING_AWAY)
            else:
                why = "the backend broke off"
                if self.tunnel is not None and self.tunnel.broke_since(self.mark):
                    why = f"the ssh tunnel to {self.tunnel.status.host} broke"
                self.tracked.note(why, Verdict.ERROR)
                # cut, as the backend did: a close frame would make it look orderly
                if self.request.transport is not None:
                    self.request.transport.abort()
            await asyncio.wait((up, down), timeout=_CLOSE_TIMEOUT)
        finally:
            for task in (up, down, revoked):
                task.cancel()
            await asyncio.gather(up, down, revoked, return_exceptions=True)


def _masked(masker: Masker, data: str | bytes) -> str | bytes:
    if isinstance(data, str):
        return masker.text(data)
    stream = masker.stream()
    return stream.feed(data) + stream.flush()


async def _close(
    socket: aiohttp.ClientWebSocketResponse | web.WebSocketResponse,
    code: int,
    reason: str = "",
) -> None:
    if socket.closed:
        return
    with contextlib.suppress(Exception):
        async with asyncio.timeout(_CLOSE_TIMEOUT + 1):
            await socket.close(code=code, message=reason.encode("utf-8", "replace")[:123])


async def _hang_up(socket: aiohttp.ClientWebSocketResponse) -> None:
    await _close(socket, WSCloseCode.GOING_AWAY)
    # a lost connection marks the socket closed but leaves its response open
    socket._response.close()

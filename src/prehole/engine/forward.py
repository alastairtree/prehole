"""Forwarding one HTTP request to the backend and streaming the answer back."""

from __future__ import annotations

import contextlib
import os
import socket
import struct
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass

import aiohttp
from aiohttp import web
from multidict import CIMultiDict, CIMultiDictProxy

from ..auth.base import Authenticator, SignInRequired
from ..auth.oauth import ProviderUnavailable
from ..net import UnsupportedProxyError, proxy_for_session
from ..tunnel import Lease, TunnelError
from . import replies
from .body import REPLAY_LIMIT, RequestBody
from .events import Verdict
from .exchange import Config, Tracked
from .headers import (
    UnresolvedPlaceholder,
    clean_cookie,
    end_to_end,
    mask_text,
    worth_masking,
)
from .rewrite import MASK, Decoder, Masker, UrlRewriter, is_rewritable, is_text
from .signing import Signed, backend_url, shown_url, sign, sign_failure
from .wire import has_control

_UNDECODABLE = ("br", "zstd", "compress", "*")
_ERRORS = (aiohttp.ClientError, OSError, ValueError)
_SLICE = 64 * 1024  # compressed input handed to the decoder at a time
# headers that describe the exact bytes, which a transformed body no longer is
_OF_THE_BYTES = ("Accept-Ranges", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest")
_VALIDATORS = ("If-Match", "If-None-Match", "If-Range")

Transform = Callable[[bytes, bool], Iterator[bytes]]


@dataclass
class Upstream:
    status: int
    reason: str
    headers: CIMultiDictProxy[str] | CIMultiDict[str]
    chunks: AsyncIterator[bytes]
    response: aiohttp.ClientResponse | None = None


@dataclass
class Forwarder:
    """One request on its way to the backend."""

    slug: str
    config: Config
    authenticator: Authenticator
    session: aiohttp.ClientSession
    request: web.BaseRequest
    tracked: Tracked
    target: str
    scheme: str  # of the local listener
    body: RequestBody | None = None  # when the body had to be read before letting it through
    tunnel: Lease | None = None
    mark: int = 0  # the tunnel's, when the request set off

    async def run(self) -> web.StreamResponse:
        body = self.body
        if body is None and self.request.body_exists:
            body = RequestBody(self.request, self.tracked.request)
        try:
            response = await self._exchange(body)
        except (SignInRequired, UnresolvedPlaceholder, ProviderUnavailable) as error:
            response = sign_failure(error, self.slug, self.tracked)
        # a client still waiting for "100 Continue" would have its next request read as the body
        if body is not None and body.untouched:
            response.force_close()
        return response

    async def _sign(self) -> Signed:
        signed = await sign(self.authenticator, self.config, self.request, self.tracked)
        rewrites = self.config.profile.backend.rewrite_urls
        if rewrites or (self.config.profile.backend.mask_credentials and signed.added):
            _limit_encodings(signed.headers)
            _strengthen_validators(signed.headers)
        return signed

    async def _send(self, signed: Signed, body: RequestBody | None) -> aiohttp.ClientResponse:
        return await self.session.request(
            self.request.method,
            backend_url(self.config, self.target),
            headers=signed.headers,
            data=None if body is None else body.stream(),
            allow_redirects=False,
            proxy=proxy_for_session(self.session, self.config.profile.url),
        )

    async def _exchange(self, body: RequestBody | None) -> web.StreamResponse:
        if self.tunnel is not None:
            self.mark = self.tunnel.mark()
        signed = await self._sign()
        self.tracked.ex.backend_url = shown_url(self.config, self.target, self.tracked)
        open_responses: list[aiohttp.ClientResponse] = []
        try:
            try:
                first = await self._send(signed, body)
                open_responses.append(first)
                upstream = _upstream(first)
                if first.status == 401 and await self.authenticator.rejected(signed.auth):
                    upstream, signed = await self._retry(upstream, signed, body, open_responses)
                if self._partial_text(upstream, signed) and (body is None or await body.complete()):
                    upstream = await self._whole(upstream, signed, body, open_responses)
            except ProviderUnavailable:
                raise
            except _ERRORS as error:
                if body is not None and body.error:
                    self.tracked.note(f"bad request body: {body.error}", Verdict.ERROR)
                    return replies.error(400, "bad_request", "The request body could not be read")
                return self._unreachable(error)
            if body is not None:
                body.answered = True
            return await self._relay(upstream, signed)
        finally:
            for response in open_responses:
                response.close() if not response.content.at_eof() else response.release()

    async def _retry(
        self,
        refused: Upstream,
        signed: Signed,
        body: RequestBody | None,
        open_responses: list[aiohttp.ClientResponse],
    ) -> tuple[Upstream, Signed]:
        """Send once more, if the body can be: otherwise the 401 stands."""
        assert refused.response is not None  # noqa: S101
        if body is not None:
            # keep the refusal, in case the rest of the body turns out too long to repeat
            saved = bytearray()
            async for chunk in refused.chunks:
                saved += chunk
                if len(saved) > REPLAY_LIMIT:
                    return _replayed(refused, bytes(saved), refused.chunks), signed
            refused.response.close()  # stops the first upload
            if not await body.complete():
                return _replayed(refused, bytes(saved)), signed
        refused.response.close()
        sent_before = signed.added
        signed = await self._sign()
        signed.added.extend(c for c in sent_before if c not in signed.added)
        response = await self._send(signed, body)
        open_responses.append(response)
        self.tracked.ex.retried = True
        return _upstream(response), signed

    def _partial_text(self, upstream: Upstream, signed: Signed) -> bool:
        """A piece of a body that would have to be changed: it cannot be done to a piece."""
        if self.request.method != "GET" or upstream.status != 206:
            return False
        if "Range" not in signed.headers:
            return False
        backend = self.config.profile.backend
        kind = upstream.headers.get("Content-Type", "")
        if backend.rewrite_urls and is_rewritable(kind):
            return True
        signs = backend.mask_credentials and bool(signed.added)
        return signs and (is_text(kind) or kind.lower().startswith("multipart/byteranges"))

    async def _whole(
        self,
        partial: Upstream,
        signed: Signed,
        body: RequestBody | None,
        open_responses: list[aiohttp.ClientResponse],
    ) -> Upstream:
        assert partial.response is not None  # noqa: S101
        partial.response.close()
        signed.headers.popall("Range", None)
        signed.headers.popall("If-Range", None)
        response = await self._send(signed, body)
        open_responses.append(response)
        return _upstream(response)

    def _unreachable(self, error: Exception) -> web.Response:
        if lost := tunnel_trouble(error, self.tunnel, self.mark):
            self.tracked.note(lost.message, Verdict.ERROR)
            return replies.error(502, lost.code, lost.message)
        if isinstance(error, TimeoutError):
            self.tracked.note("timed out connecting to the backend", Verdict.ERROR)
            return replies.error(504, "backend_timeout", "Timed out connecting to the backend")
        why = describe(error)
        self.tracked.note(why, Verdict.ERROR)
        return replies.error(502, "backend_unreachable", why)

    async def _relay(self, upstream: Upstream, signed: Signed) -> web.StreamResponse:
        if problem := unfit(upstream.reason, upstream.headers):
            self.tracked.note(problem, Verdict.ERROR)
            return replies.error(502, "bad_response", problem)
        reason = upstream.reason
        if self.config.profile.backend.mask_credentials:
            reason = mask_text(reason, worth_masking(signed.added), MASK)
        headers, transform = prepare_response(
            self.config,
            self.request,
            self.scheme,
            upstream.status,
            upstream.headers,
            signed.added,
        )
        response = replies.Relay(status=upstream.status, reason=reason)
        for name, value in headers.items():
            response.headers.add(name, value)
        self.tracked.responded(upstream.status, reason, headers)
        await response.prepare(self.request)
        self.request.writer.send_headers()  # an event stream may not have a body for a while
        if self.request.method == "HEAD" or upstream.status in (204, 304):
            return response
        try:
            body = self.tracked.ex.response_body
            body.broken = True  # until all of it has come
            await self._pump(upstream.chunks, transform, response.write)
            body.broken = False
            await response.write_eof()
        except _BackendBroke as broke:
            why = f"the backend broke off: {broke}"
            if self.tunnel is not None and self.tunnel.broke_since(self.mark):
                why = f"the ssh tunnel to {self.tunnel.status.host} broke"
            self.tracked.note(why, Verdict.ERROR)
            self._cut()
        except ConnectionError:
            self.tracked.note("client disconnected")
        else:
            # a backend may answer before it has read the whole upload
            if upstream.response is not None and upstream.status < 300:
                with contextlib.suppress(*_ERRORS):
                    await upstream.response.wait_for_close()
        return response

    async def _pump(
        self,
        chunks: AsyncIterator[bytes],
        transform: Transform | None,
        write: Callable[[bytes], Awaitable[None]],
    ) -> None:
        end = False
        while not end:
            try:
                try:
                    chunk = await anext(chunks)
                except StopAsyncIteration:
                    chunk, end = b"", True
                # each piece is written, and drained, before the next is decoded
                for piece in [chunk] if transform is None else transform(chunk, end):
                    if piece:
                        self.tracked.response.feed(piece)
                        try:
                            await write(piece)
                        except ConnectionError as error:
                            raise _ClientGone from error
            except _ClientGone:
                raise ConnectionResetError from None
            except _ERRORS as error:
                raise _BackendBroke(describe(error)) from None

    def _cut(self) -> None:
        """Drop the client connection, so a partial body cannot pass for a whole one."""
        transport = self.request.transport
        # without chunks or a length (HTTP/1.0), only a reset tells a cut from an end
        if self.request.version < (1, 1) and transport is not None:
            if sock := transport.get_extra_info("socket"):
                now = struct.pack("hh" if os.name == "nt" else "ii", 1, 0)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, now)
            transport.abort()
        self.request.protocol.force_close()


class _BackendBroke(Exception):
    pass


class _ClientGone(Exception):
    pass


def _upstream(response: aiohttp.ClientResponse) -> Upstream:
    return Upstream(
        response.status,
        response.reason or "",
        response.headers,
        response.content.iter_any().__aiter__(),
        response,
    )


def _replayed(
    refused: Upstream, saved: bytes, rest: AsyncIterator[bytes] | None = None
) -> Upstream:
    async def chunks() -> AsyncIterator[bytes]:
        yield saved
        if rest is not None:
            async for chunk in rest:
                yield chunk

    return Upstream(refused.status, refused.reason, refused.headers, chunks())


def tunnel_trouble(error: Exception, tunnel: Lease | None, mark: int) -> TunnelError | None:
    """The error as the tunnel's, when it is."""
    if tunnel is None:
        return None
    if isinstance(error, TunnelError):
        return error
    if tunnel.broke_since(mark):
        return TunnelError(f"the ssh tunnel to {tunnel.status.host} broke")
    return None


def describe(error: Exception) -> str:
    """Why the backend could not be talked to, without quoting anything that was sent."""
    if isinstance(error, aiohttp.ClientConnectorCertificateError):
        return "the backend's certificate could not be verified"
    if isinstance(error, aiohttp.ClientConnectorError):
        reason = error.os_error.strerror or type(error.os_error).__name__
        return f"cannot connect to {error.host}:{error.port}: {reason}"
    if isinstance(error, UnsupportedProxyError):
        return str(error)
    return type(error).__name__


def _limit_encodings(headers: CIMultiDict[str]) -> None:
    """Ask only for encodings that can be undone."""
    accepted = headers.getall("Accept-Encoding", [])
    if not accepted:
        return
    kept = [
        part.strip()
        for value in accepted
        for part in value.split(",")
        if part.partition(";")[0].strip().lower() not in _UNDECODABLE
    ]
    headers.popall("Accept-Encoding")
    headers["Accept-Encoding"] = ", ".join(filter(None, kept)) or "identity"


def unfit(reason: str, headers: CIMultiDictProxy[str] | CIMultiDict[str]) -> str:
    """Why a backend's response head cannot be passed on, or "" if it can."""
    codings = ",".join(headers.getall("Transfer-Encoding", [])).strip().lower()
    if codings not in ("", "chunked"):
        return "the backend used a Transfer-Encoding prehole cannot undo"
    if has_control(reason) or any(has_control(k) or has_control(v) for k, v in headers.items()):
        return "the backend sent a control character in a header"
    return ""


def _strengthen_validators(headers: CIMultiDict[str]) -> None:
    """Undo the W/ that was put on the backend's ETag, so it recognises its own tag."""
    for name in _VALIDATORS:
        if values := headers.getall(name, []):
            headers.popall(name)
            for value in values:
                headers.add(name, value.replace('W/"', '"'))


def prepare_response(
    config: Config,
    request: web.BaseRequest,
    scheme: str,
    status: int,
    received: CIMultiDictProxy[str] | CIMultiDict[str],
    added: list[str],
) -> tuple[CIMultiDict[str], Transform | None]:
    """The headers to send the client, and what to do to the body, if anything."""
    profile = config.profile
    headers = end_to_end(received)  # ty: ignore[invalid-argument-type]
    cookies = headers.popall("Set-Cookie", [])
    if not profile.strips_cookies:
        for cookie in cookies:
            headers.add("Set-Cookie", clean_cookie(cookie, secure_ok=scheme == "https"))

    rewriter = None
    if profile.backend.rewrite_urls:
        local = f"{scheme}://{request.headers.get('Host', '')}"
        rewriter = UrlRewriter(profile.url, local)
    masker = Masker(added if profile.backend.mask_credentials else [])

    if rewriter or masker:
        fixed: CIMultiDict[str] = CIMultiDict()
        for name, value in headers.items():
            if rewriter and name.lower() in ("location", "content-location", "link"):
                value = rewriter.text(value)
            fixed.add(name, masker.text(value) if masker else value)
        headers = fixed

    content_type = headers.get("Content-Type", "")
    rewrite = rewriter is not None and is_rewritable(content_type)
    textual = rewrite or (bool(masker) and is_text(content_type))
    if textual:
        for name in _OF_THE_BYTES:
            headers.popall(name, None)
        if (etag := headers.get("ETag", "")).startswith('"'):
            headers["ETag"] = f"W/{etag}"
    # a credential can be echoed in a body of any type, so all of them are searched
    if not (rewrite or masker) or status in (204, 304):
        return headers, None
    if request.method == "HEAD" and not textual:
        return headers, None
    encodings = ", ".join(headers.getall("Content-Encoding", []))
    if status == 206 and encodings.strip().lower() not in ("", "identity"):
        return headers, None  # the middle of a compressed stream cannot be decoded
    decoder = Decoder.for_encoding(encodings)
    if decoder is None:
        return headers, None
    headers.popall("Content-Encoding", None)
    headers.popall("Content-Length", None)
    stages = []
    if masker:
        stages.append(masker.stream())
    if rewrite and rewriter is not None:
        stages.append(rewriter.stream())

    def transform(chunk: bytes, end: bool) -> Iterator[bytes]:
        for start in range(0, len(chunk), _SLICE):
            for piece in decoder.pieces(chunk[start : start + _SLICE]):
                yield through(piece, False)
        if end:
            decoder.flush()
            yield through(b"", True)

    def through(data: bytes, end: bool) -> bytes:
        for stage in stages:
            data = stage.feed(data)
            if end:
                data += stage.flush()
        return data

    return headers, transform

"""A client's request body: streamed on, and kept while it is small enough to send again."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

from aiohttp import web

from .exchange import Capture

REPLAY_LIMIT = 1024 * 1024


class RequestBody:
    def __init__(self, request: web.BaseRequest, capture: Capture) -> None:
        self._request = request
        self._capture = capture
        self._lock = asyncio.Lock()  # a cancelled first send may still be letting go
        self._kept: list[bytes] = []
        self._size = 0
        self._overflow = (request.content_length or 0) > REPLAY_LIMIT
        self._eof = False
        self.continue_due = expects_continue(request)
        self.answered = False  # the final response has started: too late for 100 Continue
        self.error = ""  # the client's side of the upload failed

    @property
    def kept(self) -> bytes:
        """The body so far: all of it once `complete()` has said True."""
        return b"".join(self._kept)

    @property
    def untouched(self) -> bool:
        return self.continue_due

    async def _read(self) -> bytes:
        async with self._lock:
            if self._eof:
                return b""
            if self.continue_due and not self.answered:
                self.continue_due = False
                await self._request.writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                await self._request.writer.drain()
                self._request.writer.output_size = 0
            try:
                chunk = await self._request.content.readany()
            except Exception as error:
                self.error = type(error).__name__
                raise
            if not chunk:
                self._eof = True
                return b""
            self._capture.feed(chunk)
            self._size += len(chunk)
            self._overflow = self._overflow or self._size > REPLAY_LIMIT
            if self._overflow:
                self._kept.clear()
            else:
                self._kept.append(chunk)
            return chunk

    async def stream(self) -> AsyncIterator[bytes]:
        for chunk in list(self._kept):
            yield chunk
        while chunk := await self._read():
            yield chunk

    async def complete(self) -> bool:
        """Read the rest. True if all of it was kept, so it can be sent again."""
        while not (self._eof or self._overflow):
            await self._read()
        return not self._overflow


def expects_continue(request: web.BaseRequest) -> bool:
    expect = request.headers.get("Expect", "").lower()
    return expect == "100-continue" and request.version >= (1, 1)

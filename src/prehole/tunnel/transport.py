"""An ssh channel that looks like a network connection to asyncio.

A channel already is a stream with flow control, half-close and errors, so it is handed to
aiohttp (and TLS) as a transport. The other way, a socket pair, would copy every byte twice and,
worse, could not say that a tunnel broke: a cut response would look like a finished one.
"""

from __future__ import annotations

import asyncio
from typing import Any

_HIGH = 256 * 1024  # written and not yet sent, before the writer is asked to wait


def broke() -> ConnectionResetError:
    return ConnectionResetError("the ssh tunnel broke")


class ChannelTransport(asyncio.Transport):
    """Both ends: asyncssh calls the session methods, asyncio the transport ones."""

    _start_tls_compatible = True  # loop.start_tls asks; the channel has all it uses

    def __init__(self) -> None:
        super().__init__()
        self._loop = asyncio.get_running_loop()
        self._channel: Any = None
        self._protocol: asyncio.BaseProtocol = asyncio.Protocol()
        self._paused = True  # until there is a protocol to deliver to
        self._closing = False
        self._eof = False  # the far end said it has finished
        self._lost = False
        self._error: Exception | None = None

    # -- what asyncssh calls

    def connection_made(self, channel: Any) -> None:
        self._channel = channel
        channel.pause_reading()
        channel.set_write_buffer_limits(high=_HIGH)

    def session_started(self) -> None:
        pass

    def data_received(self, data: bytes, datatype: int | None) -> None:
        if self._closing:
            return
        protocol: Any = self._protocol
        try:
            if isinstance(protocol, asyncio.BufferedProtocol):  # TLS
                view = memoryview(data)
                while view:
                    buffer = memoryview(protocol.get_buffer(len(view)))
                    size = min(len(buffer), len(view))
                    buffer[:size] = view[:size]
                    protocol.buffer_updated(size)
                    view = view[size:]
            else:
                protocol.data_received(data)
        except Exception as error:
            self._error = error
            self.abort()

    def eof_received(self) -> bool:
        self._eof = True
        protocol: Any = self._protocol
        if not protocol.eof_received():
            self._loop.call_soon(self.close)
        return True  # the channel stays open for sending until close() says otherwise

    def pause_writing(self) -> None:
        self._protocol.pause_writing()

    def resume_writing(self) -> None:
        self._protocol.resume_writing()

    def connection_lost(self, error: Exception | None) -> None:
        if self._lost:
            return
        self._lost = True
        # A channel that goes without saying it had finished was cut: the connection under
        # it went. The protocol must not take what it has for the whole answer.
        if self._error is None and not self._closing and (error is not None or not self._eof):
            self._error = broke()
        self._closing = True
        self._loop.call_soon(self._protocol.connection_lost, self._error)

    # -- what asyncio and aiohttp call

    def set_protocol(self, protocol: asyncio.BaseProtocol) -> None:
        self._protocol = protocol

    def get_protocol(self) -> asyncio.BaseProtocol:
        return self._protocol

    def is_reading(self) -> bool:
        return not self._paused and not self._closing

    def pause_reading(self) -> None:
        self._paused = True
        if not self._closing:
            self._channel.pause_reading()

    def resume_reading(self) -> None:
        self._paused = False
        # the channel delivers what it held at once, which no protocol expects from inside
        # its own call: so later
        self._loop.call_soon(self._resume)

    def _resume(self) -> None:
        if not self._paused and not self._closing:
            self._channel.resume_reading()

    def write(self, data: Any) -> None:
        if self._closing or not data:
            return
        try:
            self._channel.write(bytes(data))
        except OSError:  # the channel is gone; connection_lost follows
            self._error = self._error or broke()

    def writelines(self, list_of_data: Any) -> None:
        self.write(b"".join(list_of_data))

    def can_write_eof(self) -> bool:
        return True

    def write_eof(self) -> None:
        if not self._closing:
            self._channel.write_eof()

    def get_write_buffer_size(self) -> int:
        return 0 if self._lost else self._channel.get_write_buffer_size()

    def set_write_buffer_limits(self, high: int | None = None, low: int | None = None) -> None:
        if not self._lost:
            self._channel.set_write_buffer_limits(high, low)

    def get_write_buffer_limits(self) -> tuple[int, int]:
        return _HIGH // 4, _HIGH

    def is_closing(self) -> bool:
        return self._closing

    def close(self) -> None:
        if not self._closing:
            self._closing = True
            self._channel.close()

    def _force_close(self, error: Exception | None) -> None:
        """What asyncio's TLS calls on the transport under it when the handshake fails."""
        self._error = error or self._error
        self.abort()

    def abort(self) -> None:
        if not self._lost:
            self._closing = True
            self._channel.abort()

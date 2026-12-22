"""A tunnel somebody else runs, reached as a SOCKS5 proxy (RFC 1928), as `ssh -D` opens."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import struct
import time

from .base import Connection, Factory, Link, LinkLost, Tunnel
from .errors import TunnelError

_REPLIES = {
    1: "general failure",
    2: "not allowed",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "it took too long",
    7: "command not supported",
    8: "address type not supported",
}


def _request(host: str, port: int) -> bytes:
    """CONNECT, with a name passed on as a name so that the far side looks it up."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            name = host.encode("idna")
        except UnicodeError:
            raise TunnelError(f"{host!r} is not a host name", "backend_unreachable") from None
        if len(name) > 255:
            raise TunnelError("the host name is too long", "backend_unreachable") from None
        target = b"\x03" + bytes([len(name)]) + name
    else:
        target = (b"\x01" if address.version == 4 else b"\x04") + address.packed
    return b"\x05\x01\x00" + target + struct.pack(">H", port)


async def _read(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = await asyncio.get_running_loop().sock_recv(sock, size - len(data))
        if not chunk:
            raise ConnectionResetError("the SOCKS proxy closed the connection")
        data += chunk
    return bytes(data)


async def _greet(host: str, port: int) -> socket.socket:
    """A connection to the proxy that is ready to be told where to go."""
    loop = asyncio.get_running_loop()
    failure: OSError | None = None
    for family, kind, proto, _, address in await loop.getaddrinfo(
        host, port, type=socket.SOCK_STREAM
    ):
        sock = socket.socket(family, kind, proto)
        sock.setblocking(False)
        try:
            await loop.sock_connect(sock, address)
            await loop.sock_sendall(sock, b"\x05\x01\x00")
            if await _read(sock, 2) != b"\x05\x00":
                raise ConnectionRefusedError("it is not a SOCKS5 proxy without a password")
            return sock
        except OSError as error:
            sock.close()
            failure = error
        except BaseException:
            sock.close()
            raise
    raise failure or ConnectionRefusedError("no address")


class SocksLink(Link):
    def __init__(self, host: str, port: int) -> None:
        self.host, self.port = host, port
        self._failed = asyncio.Event()

    async def open(
        self,
        host: str,
        port: int,
        factory: Factory,
        context: ssl.SSLContext | None,
        server_hostname: str | None,
    ) -> Connection:
        loop = asyncio.get_running_loop()
        try:
            sock = await _greet(self.host, self.port)
        except OSError as error:
            self._failed.set()
            raise LinkLost from error
        try:
            await loop.sock_sendall(sock, _request(host, port))
            version, reply, _, kind = await _read(sock, 4)
            if version != 5 or reply:
                why = _REPLIES.get(reply, f"error {reply}")
                raise TunnelError(
                    f"the SOCKS proxy cannot connect to {host}:{port}: {why}",
                    "backend_unreachable",
                )
            size = {1: 4, 4: 16}.get(kind) or (await _read(sock, 1))[0]
            await _read(sock, size + 2)
            return await loop.create_connection(
                factory,
                sock=sock,
                ssl=context,
                server_hostname=server_hostname if context else None,
            )
        except ConnectionResetError as error:
            sock.close()
            raise TunnelError(
                f"the SOCKS proxy cannot connect to {host}:{port}", "backend_unreachable"
            ) from error
        except BaseException:
            sock.close()
            raise

    async def watch(self) -> None:
        await self._failed.wait()  # nothing is held open: a request finds out

    @property
    def lost(self) -> bool:
        return self._failed.is_set()

    async def close(self) -> None:
        self._failed.set()


class SocksTunnel(Tunnel):
    async def _connect(self) -> Link:
        assert self.via.port is not None  # noqa: S101
        started = time.monotonic()
        async with asyncio.timeout(10):
            (await _greet(self.via.host, self.via.port)).close()
        link = SocksLink(self.via.host, self.via.port)
        link.latency_ms = (time.monotonic() - started) * 1000
        return link

"""aiohttp over a tunnel: the one place that leans on a private part of aiohttp."""

from __future__ import annotations

import asyncio
import socket
import ssl
from typing import Any, Protocol

import aiohttp
from aiohttp.abc import AbstractResolver, ResolveResult

from .base import Connection, Factory

# the step of TCPConnector that opens the socket; aiohttp-socks overrides the same one
_HOOK = "_wrap_create_connection"


class Route(Protocol):
    """Somewhere connections can be made from."""

    connect_timeout: float

    async def open(
        self,
        host: str,
        port: int,
        factory: Factory,
        context: ssl.SSLContext | None,
        server_hostname: str | None,
    ) -> Connection: ...


class _FarSide(AbstractResolver):
    """Names are looked up where the connection is made, so nothing is looked up here."""

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        return [
            ResolveResult(
                hostname=host,
                host=host,
                port=port,
                family=socket.AF_INET,
                proto=socket.IPPROTO_TCP,
                flags=socket.AI_NUMERICHOST,
            )
        ]

    async def close(self) -> None:
        pass


class TunnelConnector(aiohttp.TCPConnector):
    """A connector whose connections are made by the far side of a route."""

    def __init__(self, route: Route, **options: Any) -> None:
        if not hasattr(aiohttp.TCPConnector, _HOOK):
            # without it aiohttp would connect from this machine, past the tunnel
            raise RuntimeError(
                f"this version of aiohttp ({aiohttp.__version__}) cannot be used with tunnels: "
                f"TCPConnector.{_HOOK} is gone. Install an earlier aiohttp and report it"
            )
        super().__init__(resolver=_FarSide(), use_dns_cache=False, **options)
        self._route = route

    async def _wrap_create_connection(
        self, protocol_factory: Factory, *args: Any, **kwargs: Any
    ) -> tuple[asyncio.Transport, Any]:
        request = kwargs["req"]
        context = kwargs.get("ssl")
        try:
            return await self._route.open(
                request.url.raw_host or "",
                request.port,
                protocol_factory,
                context if isinstance(context, ssl.SSLContext) else None,
                kwargs.get("server_hostname"),
            )
        except (ssl.CertificateError, ssl.SSLCertVerificationError) as error:
            raise aiohttp.ClientConnectorCertificateError(request.connection_key, error) from error
        except ssl.SSLError as error:
            raise aiohttp.ClientConnectorSSLError(request.connection_key, error) from error

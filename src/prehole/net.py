"""Outgoing connections: proxies, loopback names and the client sessions."""

from __future__ import annotations

import ipaddress
import socket
import urllib.request
from typing import Any
from urllib.parse import urlsplit

import aiohttp
from aiohttp.abc import AbstractResolver, ResolveResult

from prehole.profile import Backend
from prehole.tls import client_context
from prehole.tunnel.connector import Route, TunnelConnector

_MAX_HEADER = 64 * 1024
_MAX_HEADERS = 512
_AUTO_HEADERS = ("User-Agent", "Accept", "Accept-Encoding", "Content-Type")


def is_loopback(host: str) -> bool:
    """Whether a host name or address can only mean this machine."""
    host = host.strip("[]").rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return (mapped or address).is_loopback


class UnsupportedProxyError(aiohttp.ClientConnectionError):
    """The configured proxy cannot be used, and going round it would be wrong."""


def proxy_for_session(session: aiohttp.ClientSession, url: str) -> str | None:
    """`proxy_for`, but none for a session that goes through a tunnel."""
    return None if isinstance(session.connector, TunnelConnector) else proxy_for(url)


def proxy_for(url: str) -> str | None:
    """The HTTP proxy to reach a URL through, if any. It may hold a password: do not log it."""
    parts = urlsplit(url)
    host = parts.hostname
    if not host or is_loopback(host):
        return None
    scheme = {"ws": "http", "wss": "https"}.get(parts.scheme, parts.scheme)
    proxies = urllib.request.getproxies()
    proxy = proxies.get(scheme) or proxies.get("all")
    if not proxy or urllib.request.proxy_bypass(parts.netloc.rpartition("@")[2]):
        return None
    if "://" not in proxy:
        proxy = f"http://{proxy}"
    if urlsplit(proxy).scheme not in ("http", "https"):
        # not quoting the proxy: it may hold a password
        raise UnsupportedProxyError("SOCKS proxies are not supported: set HTTPS_PROXY or NO_PROXY")
    return proxy


class LoopbackResolver(AbstractResolver):
    """Resolves `*.localhost` to loopback (RFC 6761); everything else as the OS does."""

    def __init__(self) -> None:
        self._system = aiohttp.ThreadedResolver()

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        if not host.rstrip(".").lower().endswith(".localhost"):
            return await self._system.resolve(host, port, family)
        return [
            ResolveResult(
                hostname=host,
                host=address,
                port=port,
                family=each,
                proto=socket.IPPROTO_TCP,
                flags=socket.AI_NUMERICHOST,
            )
            for each, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1"))
            if family in (socket.AF_UNSPEC, each)
        ]

    async def close(self) -> None:
        await self._system.close()


def _session(backend: Backend, route: Route | None = None, **options: Any) -> aiohttp.ClientSession:
    context = client_context(backend)
    if route is None:
        connector = aiohttp.TCPConnector(ssl=context, resolver=LoopbackResolver(), limit=0)
    else:  # loopback names then mean the far machine's
        connector = TunnelConnector(route, ssl=context, limit=0)
    return aiohttp.ClientSession(
        connector=connector,
        cookie_jar=aiohttp.DummyCookieJar(),
        trust_env=False,  # it would read .netrc
        max_line_size=_MAX_HEADER,
        max_field_size=_MAX_HEADER,
        max_headers=_MAX_HEADERS,
        **options,
    )


def new_session(backend: Backend, route: Route | None = None) -> aiohttp.ClientSession:
    """A session that passes traffic through untouched. Give each request `proxy_for(url)`."""
    connect = backend.connect_timeout
    if route is not None:  # the tunnel gives up first, and can say why
        connect = 2 * connect + 1
    return _session(
        backend,
        route,
        auto_decompress=False,
        skip_auto_headers=_AUTO_HEADERS,
        timeout=aiohttp.ClientTimeout(total=None, connect=connect),
    )


def json_session(backend: Backend, route: Route | None = None) -> aiohttp.ClientSession:
    """A session for talking to identity providers."""
    return _session(backend, route, timeout=aiohttp.ClientTimeout(total=20))

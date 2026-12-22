"""Shared fixtures: a real backend that echoes requests, and proxies in front of it."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import os
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import aiohttp
import pytest
from aiohttp import web
from textual._context import active_app
from textual._wait import wait_for_idle
from textual.pilot import Pilot, WaitForScreenTimeout

from prehole.auth.base import Authenticator
from prehole.engine.events import Bus, Event, EventKind, Exchange
from prehole.engine.server import ProxyServer
from prehole.paths import Home
from prehole.profile import FIRST_PROXY_PORT, Profile
from prehole.secrets import Secrets

Handler = Callable[[web.Request], Awaitable[web.StreamResponse]]


@pytest.fixture(autouse=True)
def _ports_of_this_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests that run in parallel must not both find the same port free, then both open it."""
    worker = int(os.environ.get("PYTEST_XDIST_WORKER", "gw0").removeprefix("gw"))
    monkeypatch.setattr("prehole.store.FIRST_PROXY_PORT", FIRST_PROXY_PORT + 300 * worker)


@pytest.fixture(autouse=True)
def _keys_are_dealt_with(monkeypatch: pytest.MonkeyPatch) -> None:
    """Give the next key to an app only once it is done with the last one.

    Textual's own wait goes by how busy the processor is, which on Windows is told in steps of
    16 ms and on a loaded machine says little.
    """

    async def wait(*sleeps: float) -> None:
        app = active_app.get()
        calm = 0
        for _ in range(100):
            await asyncio.sleep(0)
            with contextlib.suppress(WaitForScreenTimeout):  # one of them waits for the test
                await Pilot(app)._wait_for_screen(timeout=1)
            pumps = [app, *app._registry]
            calm = calm + 1 if all(p.message_queue_size == 0 for p in pumps) else 0
            if calm == 3 or app._exit:
                break
        await wait_for_idle(*sleeps)

    monkeypatch.setattr("textual.app.wait_for_idle", wait)
    monkeypatch.setattr("textual.pilot.wait_for_idle", wait)


class Backend:
    """An echoing backend. `routes[path]` overrides what a path does."""

    def __init__(self) -> None:
        self.routes: dict[str, Handler] = {}
        self.seen: list[dict[str, Any]] = []
        self.url = ""
        self._runner: web.AppRunner | None = None

    async def start(self) -> None:
        app = web.Application(client_max_size=0)
        app.router.add_route("*", "/{path:.*}", self._handle)
        self._runner = web.AppRunner(app, auto_decompress=False, shutdown_timeout=0.1)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        self.url = f"http://127.0.0.1:{self._runner.addresses[0][1]}"

    async def stop(self) -> None:
        if self._runner:
            await self._runner.cleanup()

    async def _handle(self, request: web.Request) -> web.StreamResponse:
        if handler := self.routes.get(request.path):
            return await handler(request)
        body = await request.read()
        seen = {
            "method": request.method,
            "target": request.raw_path,
            "headers": [[name, value] for name, value in request.headers.items()],
            "body": body.decode("latin-1"),
        }
        self.seen.append(seen)
        return web.json_response(seen)


def echoed(data: dict[str, Any], name: str) -> list[str]:
    """The values of a header as the backend received it."""
    return [value for key, value in data["headers"] if key.lower() == name.lower()]


@pytest.fixture
async def backend() -> AsyncIterator[Backend]:
    server = Backend()
    await server.start()
    yield server
    await server.stop()


@pytest.fixture
def home(tmp_path) -> Home:
    return Home(tmp_path / "home").ensure()


class Proxy:
    """A running ProxyServer with what tests need to talk to it and watch it."""

    def __init__(self, server: ProxyServer, events: list[Event]) -> None:
        self.server = server
        self.events = events
        self.url = server.url
        self._waiters: list[tuple[int, asyncio.Future[None]]] = []

    @property
    def secrets(self) -> Secrets:
        return self.server.secrets

    @property
    def auth(self) -> dict[str, str]:
        pair = f"{self.secrets.local_user}:{self.secrets.local_password}"
        return {"Authorization": "Basic " + base64.b64encode(pair.encode()).decode()}

    def finished(self) -> list[Exchange]:
        return [e.exchange for e in self.events if e.kind is EventKind.FINISHED and e.exchange]

    async def done(self, count: int = 1) -> list[Exchange]:
        """Wait until `count` exchanges have finished."""
        if len(self.finished()) < count:
            future: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            self._waiters.append((count, future))
            async with asyncio.timeout(10):
                await future
        return self.finished()

    def observe(self, event: Event) -> None:
        for count, future in self._waiters:
            if len(self.finished()) >= count and not future.done():
                future.set_result(None)


StartProxy = Callable[..., Awaitable[Proxy]]


@pytest.fixture
async def start_proxy(backend: Backend, home: Home) -> AsyncIterator[StartProxy]:
    running: list[ProxyServer] = []

    async def start(
        authenticator: Authenticator | None = None,
        secrets: Secrets | None = None,
        **profile: Any,
    ) -> Proxy:
        profile.setdefault("url", backend.url)
        bus = Bus()
        events: list[Event] = []
        bus.subscribe(events.append)
        server = ProxyServer(
            f"p{len(running)}",
            Profile.model_validate(profile),
            secrets or Secrets.generate(),
            home,
            bus,
            authenticator,
        )
        await server.start()
        assert server.error == ""
        running.append(server)
        proxy = Proxy(server, events)
        bus.subscribe(proxy.observe)
        return proxy

    yield start
    for server in running:
        await server.stop()


@pytest.fixture
async def client() -> AsyncIterator[aiohttp.ClientSession]:
    async with aiohttp.ClientSession(
        auto_decompress=False, cookie_jar=aiohttp.DummyCookieJar()
    ) as session:
        yield session

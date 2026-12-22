"""All the proxies, following real files."""

from __future__ import annotations

import asyncio

import pytest
from aiohttp import web

from prehole.auth.base import NoAuth
from prehole.engine import supervisor as module
from prehole.engine.events import EventKind
from prehole.engine.server import ProxyState
from prehole.engine.supervisor import Supervisor, default_authenticator
from prehole.logs.reader import log_files
from prehole.profile import OAuth, Profile
from prehole.store import Store


@pytest.fixture
def store(home):
    return Store(home)


def create(store, backend, slug, **fields):
    profile = Profile.model_validate({"url": backend.url, "name": slug, **fields})
    return store.create(profile, slug=slug, assign_port=False)


@pytest.fixture
async def make(store):
    made: list[Supervisor] = []

    async def start(**options) -> Supervisor:
        supervisor = Supervisor(store, **options)
        made.append(supervisor)
        await supervisor.start()
        return supervisor

    yield start
    for supervisor in made:
        await supervisor.close()


def edit(store, slug, **changes):
    profile = store.load(slug)
    for name, value in changes.items():
        setattr(profile, name, value)
    store.save(slug, profile)


async def status(client, proxy, path="/"):
    env = proxy.client_env()
    pair = f"{env['PREHOLE_USER']}:{env['PREHOLE_PASSWORD']}"
    url = proxy.url.replace("://", f"://{pair}@")
    async with client.get(url + path) as response:
        return response.status


async def test_starts_the_enabled_ones_and_logs(make, store, backend, client, home):
    create(store, backend, "on")
    create(store, backend, "off", enabled=False)
    home.profile_file("bad").write_text("nonsense = [")
    supervisor = await make()
    assert supervisor.proxies["on"].state is ProxyState.RUNNING
    assert supervisor.proxies["off"].state is ProxyState.STOPPED
    assert [entry.slug for entry in supervisor.broken] == ["bad"]
    finished = asyncio.Event()
    supervisor.bus.subscribe(lambda e: e.kind is EventKind.FINISHED and finished.set())
    assert await status(client, supervisor.proxies["on"]) == 200
    async with asyncio.timeout(5):
        await finished.wait()
    await supervisor.close()
    ((_, path),) = log_files(home, "on")
    assert '"GET / HTTP/1.1" 200' in path.read_text()


async def test_only(make, store, backend):
    create(store, backend, "a", enabled=False)
    create(store, backend, "b")
    supervisor = await make(only=["a"])
    assert list(supervisor.proxies) == ["a"]
    assert supervisor.proxies["a"].state is ProxyState.RUNNING


async def test_enable_disable_restart(make, store, backend, client):
    create(store, backend, "a", enabled=False)
    supervisor = await make()
    await supervisor.enable("a")
    assert supervisor.proxies["a"].state is ProxyState.RUNNING
    assert store.load("a").enabled
    assert await status(client, supervisor.proxies["a"]) == 200
    before = supervisor.proxies["a"]
    await supervisor.restart("a")
    assert supervisor.proxies["a"] is not before
    assert supervisor.proxies["a"].stats.total == 1
    await supervisor.disable("a")
    assert supervisor.proxies["a"].state is ProxyState.STOPPED
    assert not store.load("a").enabled


async def test_follows_the_files(make, store, backend, client, home):
    create(store, backend, "a")
    supervisor = await make()
    proxy = supervisor.proxies["a"]

    # applied live
    policy = store.load("a").policy
    policy.deny = ["/no"]
    edit(store, "a", policy=policy)
    await supervisor.refresh()
    assert supervisor.proxies["a"] is proxy
    assert await status(client, proxy, "/no") == 403

    def change(secrets):
        secrets.local_password = "a-new-password"

    store.update_secrets("a", change)
    await supervisor.refresh()
    assert await status(client, proxy) == 200
    assert proxy.client_env()["PREHOLE_PASSWORD"] == "a-new-password"

    # needs a restart
    edit(store, "a", url=backend.url + "/base")
    await supervisor.refresh()
    assert supervisor.proxies["a"] is not proxy
    assert supervisor.proxies["a"].state is ProxyState.RUNNING

    # a broken file leaves the proxy as it was
    good = home.profile_file("a").read_text()
    home.profile_file("a").write_text("nonsense = [")
    await supervisor.refresh()
    assert supervisor.proxies["a"].state is ProxyState.RUNNING
    assert [entry.slug for entry in supervisor.broken] == ["a"]
    home.profile_file("a").write_text(good)

    create(store, backend, "b")
    edit(store, "a", enabled=False)
    await supervisor.refresh()
    assert supervisor.proxies["a"].state is ProxyState.STOPPED
    assert supervisor.proxies["b"].state is ProxyState.RUNNING

    store.delete("b")
    await supervisor.refresh()
    assert "b" not in supervisor.proxies
    assert not home.run_file("b").exists()


async def test_the_watcher_notices(make, store, backend, monkeypatch):
    monkeypatch.setattr(module, "_POLL", 0.02)
    create(store, backend, "a")
    supervisor = await make()
    stopped = asyncio.Event()
    supervisor.bus.subscribe(lambda e: e.message == "stopped" and stopped.set())
    edit(store, "a", enabled=False)
    async with asyncio.timeout(5):
        await stopped.wait()


async def test_authenticators(make, store, backend):
    made, reloaded = [], []

    class Fake(NoAuth):
        def reload(self, secrets):
            reloaded.append(secrets.client_secret)

    def factory(slug, profile, store, on_change):
        made.append(slug)
        on_change("signed in")
        return Fake()

    create(store, backend, "a")
    messages = []
    supervisor = Supervisor(store, authenticator_factory=factory)
    supervisor.bus.subscribe(lambda e: e.kind is EventKind.TOKEN and messages.append(e.message))
    await supervisor.start()
    try:
        store.update_secrets("a", lambda s: setattr(s, "client_secret", "new"))
        await supervisor.refresh()
        assert reloaded == ["new"]
        assert made == ["a"]
        edit(store, "a", oauth=OAuth(issuer="http://127.0.0.1:1"))
        await supervisor.refresh()
        assert made == ["a", "a"]
        assert messages == ["signed in", "signed in"]
    finally:
        await supervisor.close()


async def test_disabling_closes_open_websockets_with_1008(make, store, backend, client):
    async def echo(request):
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for message in ws:
            await ws.send_str(message.data)
        return ws

    backend.routes["/ws"] = echo
    create(store, backend, "a", local_auth={"mode": "none"})
    supervisor = await make()
    ws = await client.ws_connect(supervisor.proxies["a"].url + "/ws")
    await ws.send_str("hi")
    await ws.receive()
    async with asyncio.timeout(8):
        closed = asyncio.create_task(ws.receive())
        await supervisor.disable("a")
        message = await closed
    assert message.data == 1008


def test_default_authenticator(store, backend):
    plain = Profile(url="http://127.0.0.1:1")
    assert isinstance(default_authenticator("a", plain, store, print), NoAuth)

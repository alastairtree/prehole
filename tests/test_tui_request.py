"""One exchange looked at closely: the real app, a real supervisor, a real backend."""

from __future__ import annotations

import asyncio
import gzip
import json
import shlex
import subprocess
import time
import zlib

import aiohttp
import pytest
from aiohttp import web
from shells import BASH
from textual.widgets import Static

from prehole.engine.events import Body, Exchange
from prehole.logs.har import entry as har_entry
from prehole.paths import Home
from prehole.profile import LocalAuth, Policy, Profile
from prehole.store import Store
from prehole.tui.app import PreholeApp
from prehole.tui.dialogs import Confirm
from prehole.tui.dig import Dig
from prehole.tui.request import Body as Shown
from prehole.tui.request import (
    Bytes,
    Hex,
    Request,
    Side,
    body_view,
    curl_command,
    kept_words,
    shot_of,
    take,
    to_allow,
)

SECRET = "sk-very-secret-value"


@pytest.fixture
async def backend():
    seen: list[tuple[str, str, bytes]] = []

    async def answer(request: web.Request) -> web.Response:
        seen.append((request.method, request.path_qs, await request.read()))
        body = gzip.compress(json.dumps({"name": "zipped", "key": SECRET}).encode())
        return web.Response(
            body=body, content_type="application/json", headers={"Content-Encoding": "gzip"}
        )

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", answer)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    yield f"http://127.0.0.1:{runner.addresses[0][1]}", seen
    await runner.cleanup()


@pytest.fixture
def store(tmp_path):
    return Store(Home(tmp_path / "home"))


def add(store: Store, url: str, **fields) -> str:
    return store.create(Profile(name="Echo", url=url, **fields), assign_port=False)


async def until(pilot, condition, timeout: float = 8) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        await pilot.pause(0.05)


async def post(app: PreholeApp, slug: str, path: str = "/api/flows/42") -> Exchange:
    proxy = app.supervisor.proxies[slug]
    pair = aiohttp.encode_basic_auth(proxy.secrets.local_user, proxy.secrets.local_password)
    async with (
        aiohttp.ClientSession() as session,
        session.post(proxy.url + path, json={"limit": 1}, headers={"Authorization": pair}) as r,
    ):
        await r.read()
    return proxy.history[-1]


async def open_request(app, pilot, slug, exchange) -> Request:
    app.dig(slug)
    app.inspect(slug, exchange)
    await until(pilot, lambda: isinstance(app.screen, Request) and app.screen.focused)
    return app.screen


def pane(app, which: str) -> str:
    return str(app.screen.query_one(f"#{which} Static", Static).render())


async def test_shows_copies_and_sends_again(store, backend, monkeypatch):
    url, seen = backend
    slug = add(store, url)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: slug in app.supervisor.proxies)
        exchange = await post(app, slug)
        screen = await open_request(app, pilot, slug, exchange)
        assert '"name": "zipped"' in pane(app, "response")  # unzipped and pretty
        assert '"limit": 1' in pane(app, "request")
        password = app.supervisor.proxies[slug].secrets.local_password
        assert password not in app.export_screenshot()

        monkeypatch.setenv("SHELL", "/bin/bash")
        await pilot.press("y")
        words = shlex.split(app.clipboard)
        assert words[:2] == ["curl", "-X"] and "$PREHOLE_USER:$PREHOLE_PASSWORD" in words
        assert password not in app.clipboard
        assert any(word.endswith("/api/flows/42") for word in words)

        await pilot.press("p")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        await pilot.press("tab", "enter")
        await until(pilot, lambda: len(seen) == 2)
        assert seen[1] == seen[0]

        screen.query_one("#response").focus()
        await pilot.press("b")
        await until(pilot, lambda: isinstance(app.screen, Bytes))
        assert app.screen.query_one(Hex).data.startswith(b'{"name"')
        await pilot.press("left")
        assert app.screen.query_one(Hex).data == b'{"limit": 1}'
        await pilot.press("right")
        assert app.screen.query_one(Hex).data.startswith(b'{"name"')
        await pilot.press("tab")
        assert app.screen.query_one(Hex).data == b'{"limit": 1}'
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is screen)


async def test_rules_from_a_request(store, backend):
    url, _ = backend
    slug = add(store, url, policy=Policy(read_only=True))
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: slug in app.supervisor.proxies)
        exchange = await post(app, slug)
        await open_request(app, pilot, slug, exchange)
        assert app.screen.has_class("narrow")

        await pilot.press("a")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        await pilot.press("tab", "enter")
        rule = "POST /api/flows/*"
        await until(pilot, lambda: store.load(slug).policy.read_only_allow == [rule])
        assert store.load(slug).policy.allow == []  # an allow list would shut everything else

        await pilot.press("x")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        await pilot.press("tab", "enter")
        await until(pilot, lambda: store.load(slug).policy.deny == [rule])

        await pilot.press("a")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        await pilot.press("tab", "enter")
        await until(pilot, lambda: store.load(slug).policy.deny == [])


@pytest.mark.skipif(not BASH, reason="needs bash")
def test_curl_quotes_what_clients_send():
    exchange = Exchange(
        "p",
        "POST",
        "/a'b;$(id)?q=`x`",
        request_headers=[
            ("X-Note", "'; echo INJECTED #\x1b[2J"),
            ("@file", "x"),
            ("Cookie", "••••"),
        ],
        request_body=Body(100),
        duration_ms=1,
    )
    exchange.request_body.feed(b"@/etc/passwd $(boom)")
    profile = Profile(url="http://example.test", local_auth=LocalAuth(mode="header"))
    command = curl_command(shot_of(exchange), profile, "http://127.0.0.1:1")
    assert "\x1b" not in command and "Cookie" not in command and "@file" not in command
    assert '-H "X-API-Key: $PREHOLE_KEY"' in command
    script = "curl() { printf '%s\\0' \"$@\"; }\n" + command
    out = subprocess.run([BASH, "-c", script], capture_output=True, check=True).stdout
    words = out.decode().split("\0")[:-1]
    assert "X-Note: '; echo INJECTED #\x1b[2J" in words
    assert words[words.index("--data-raw") + 1] == "@/etc/passwd $(boom)"
    assert "http://127.0.0.1:1/a'b;$(id)?q=`x`" in words


def test_curl_leaves_out_a_body_no_shell_would_take():
    body = Body(1_000_000)
    body.feed(b"x" * 500_000)
    exchange = Exchange("p", "POST", "/a", request_body=body, duration_ms=1)
    profile = Profile(url="http://example.test", local_auth=LocalAuth(mode="none"))
    command = curl_command(shot_of(exchange), profile, "http://127.0.0.1:1")
    assert len(command) < 1000 and "too long for a command" in command


def test_bodies_are_cut_off_honestly_and_stay_harmless():
    body = Body(10)
    body.feed(b'{"a":"\x1b[31mred"}' * 3)
    side = shot_of(Exchange("p", "GET", "/", response_body=body)).response
    view = body_view(side).plain
    assert "\x1b" not in view and "cut off" in view
    binary = Body(100)
    binary.feed(b"\x00\x01\x02")
    assert "binary" in body_view(shot_of(Exchange("p", "GET", "/", response_body=binary)).response)


GZIP = gzip.compress(b"hello " * 1000)
RAW = zlib.compress(b"hello", wbits=-15)


@pytest.mark.parametrize(
    ("encoding", "body", "data", "cut"),
    [
        ("", b"hello", b"hello", False),
        ("gzip", GZIP, b"hello " * 1000, False),
        ("X-GZIP", GZIP + gzip.compress(b"more"), b"hello " * 1000 + b"more", False),
        ("gzip, gzip", gzip.compress(GZIP), b"hello " * 1000, False),
        ("deflate", RAW, b"hello", False),
        ("deflate", zlib.compress(b"hello"), b"hello", False),
        ("gzip", b"not packed", b"not packed", False),
        ("gzip", gzip.compress(b"a") + b"trailing", b"a", False),
        ("gzip", gzip.compress(b"x" * 101), b"x" * 100, True),
    ],
    # not made of the bodies: gzip puts the time in them, and all workers must find the same names
    ids=[
        "plain",
        "gzip",
        "two members",
        "twice",
        "raw deflate",
        "deflate",
        "not packed",
        "trailing",
        "too much",
    ],
)
def test_a_body_is_unpacked_as_far_as_it_goes(encoding, body, data, cut):
    limit = 100 if cut else 1_000_000
    taken = take(Side([("Content-Encoding", encoding)], body, len(body)), limit)
    assert (taken.data, taken.cut, taken.packed) == (data, cut, "")


def test_half_a_packed_body_is_not_all_of_it():
    side = Side([("Content-Encoding", "gzip")], GZIP[:-12], len(GZIP) - 12)
    taken = take(side, 1_000_000)
    assert taken.cut and kept_words(side, taken) == "it broke off before the end"
    side.running = True
    assert not kept_words(side, taken)  # the rest may be on its way


@pytest.mark.parametrize("encoding", ["br", "zstd", "gzip, br"])
def test_what_cannot_be_unpacked_says_what_it_is(encoding):
    side = Side([("Content-Encoding", encoding)], b"plain looking", 13)
    assert take(side, 100).packed == encoding
    assert f"{encoding}-compressed" in body_view(side).plain


def packed_exchange(encoding: str, packed: bytes) -> Exchange:
    headers = [("Content-Encoding", encoding)]
    exchange = Exchange("p", "POST", "/", request_headers=headers, response_headers=headers)
    exchange.request_body.feed(packed)
    exchange.response_body.feed(packed)
    exchange.duration_ms = 1
    return exchange


@pytest.mark.parametrize("plain", [b"\x63\x00 looks like deflate", b"c`\x00", b"text"])
@pytest.mark.parametrize("encoding", ["deflate", "gzip"])
def test_what_the_log_unpacked_is_not_unpacked_again(plain, encoding):
    packed = gzip.compress(plain) if encoding == "gzip" else zlib.compress(plain)
    shot = shot_of(json.loads(json.dumps(har_entry(packed_exchange(encoding, packed)))))
    for side in (shot.request, shot.response):
        assert take(side, 1000).data == plain and side.decoded


def test_the_log_remembers_that_an_answer_broke_off():
    exchange = Exchange("p", "GET", "/", duration_ms=1)
    exchange.response_body.feed(b"half")
    exchange.response_body.broken = True
    side = shot_of(json.loads(json.dumps(har_entry(exchange)))).response
    assert kept_words(side) == "it broke off before the end"


async def test_allow_removes_and_adds_all_it_takes(store, backend):
    url, _ = backend
    policy = Policy(read_only=True, deny=["POST /**"], allow=["/only/**"])
    slug = add(store, url, policy=policy)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: slug in app.supervisor.proxies)
        exchange = await post(app, slug)
        await open_request(app, pilot, slug, exchange)
        await pilot.press("a")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        other = store.load(slug)
        other.policy.deny.append("DELETE /**")  # added while the question is up
        store.save(slug, other)
        await pilot.press("tab", "enter")
        rule = "POST /api/flows/*"
        await until(pilot, lambda: store.load(slug).policy.allow == ["/only/**", rule])
        after = store.load(slug).policy
        assert after.deny == ["DELETE /**"] and after.read_only_allow == [rule]
        await until(pilot, lambda: app.supervisor.proxies[slug].profile.policy == after)
        assert (await post(app, slug)).status == 200


async def test_rules_that_cannot_help_are_not_saved():
    with pytest.raises(ValueError, match="cannot allow"):
        to_allow(Policy(), "TRACE", "/x", {})


async def monitor(worst: list[float]) -> None:
    while True:
        before = time.perf_counter()
        await asyncio.sleep(0.002)
        worst.append(time.perf_counter() - before - 0.002)


@pytest.mark.parametrize(
    "body",
    [
        json.dumps([{"id": i, "name": "thing"} for i in range(130_000)]).encode(),  # one line
        b"[" * 30_000 + b"]" * 30_000,  # too deep to parse
        (b"[" * 900 + b"1" + b"]" * 900 + b",") * 100,  # indents to many times its size
        b'"' + "漢".encode() * 100_000 + b'"',
    ],
    ids=["one-line", "too-deep", "indent-heavy", "wide"],
)
async def test_a_large_body_does_not_stall_the_loop(store, backend, body):
    url, _ = backend
    slug = add(store, url)
    app = PreholeApp(store)
    exchange = Exchange(
        "p", "GET", "/", status=200, response_headers=[("X", "y")], response_body=Body(len(body))
    )
    exchange.response_body.feed(body)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: slug in app.supervisor.proxies)
        app.dig(slug)
        await until(pilot, lambda: isinstance(app.screen, Dig) and app.screen.focused)
        worst: list[float] = []
        watching = asyncio.create_task(monitor(worst))
        app.inspect(slug, exchange)
        await until(pilot, lambda: isinstance(app.screen, Request) and app.screen.focused)
        shown = app.screen.query_one("#response Body", Shown)
        await until(pilot, lambda: len(shown.text) > 1000)
        await pilot.press("pagedown")
        await pilot.resize_terminal(100, 36)
        await pilot.pause(0.2)
        watching.cancel()
        # it was 1.3 s on a quick machine and is now near 50 ms; a busy CI machine needs 300
        assert max(worst) < 0.6


async def test_rules_from_a_graphql_request(store, backend):
    url, _ = backend
    slug = add(store, url, policy=Policy(read_only=True, read_only_allow=["GRAPHQL /graphql"]))
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: slug in app.supervisor.proxies)
        proxy = app.supervisor.proxies[slug]
        pair = aiohttp.encode_basic_auth(proxy.secrets.local_user, proxy.secrets.local_password)

        async def ask(query: str) -> Exchange:
            async with (
                aiohttp.ClientSession(headers={"Authorization": pair}) as session,
                session.post(proxy.url + "/graphql", json={"query": query}) as answer,
            ):
                await answer.read()
            return proxy.history[-1]

        await open_request(app, pilot, slug, await ask("{ a }"))
        # it went through, so allowing it must not offer to let every write through
        await pilot.press("a")
        await pilot.pause()
        assert not isinstance(app.screen, Confirm)
        await pilot.press("x")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        await pilot.press("escape")
        await pilot.press("escape")

        await until(pilot, lambda: isinstance(app.screen, Dig))
        await open_request(app, pilot, slug, await ask("mutation { a }"))
        await pilot.press("a")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        await pilot.press("tab", "enter")
        await until(
            pilot,
            lambda: (
                store.load(slug).policy.read_only_allow == ["GRAPHQL /graphql", "POST /graphql"]
            ),
        )

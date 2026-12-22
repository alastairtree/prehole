"""Getting a request or a response out of the UI: copying it and saving it, however large."""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import json
import os
import sys
import time
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web
from large import same
from textual.widgets import Input, Static

from prehole.clipboard import SystemClipboard
from prehole.engine.budget import MOST
from prehole.engine.events import Exchange
from prehole.paths import Home
from prehole.profile import Profile
from prehole.store import Store
from prehole.tui.app import PreholeApp
from prehole.tui.base import KeyBar
from prehole.tui.dialogs import Confirm
from prehole.tui.request import Body as Shown
from prehole.tui.request import Bytes, Request, Shot, Side, copy_body, save_body
from prehole.tui.takeout import SaveAs
from prehole.tui.traffic import TrafficList

LARGE = b"0123456789abcdef" * (MOST // 16) + b"the end"  # a little more than is kept
REPORT = {"name": "weekly", "rows": [1, 2, 3]}
UNIX = pytest.mark.skipif(sys.platform == "win32", reason="the fake programs are shell scripts")


def names_in(folder: Path) -> list[str]:
    return [p.name for p in folder.iterdir()]


class Backend:
    def __init__(self) -> None:
        self.url = ""
        self.seen: list[str] = []
        self.status = 200
        self.hold: asyncio.Event | None = None  # the second large answer waits half way

    async def answer(self, request: web.Request) -> web.StreamResponse:
        await request.read()
        self.seen.append(request.method)
        name = request.path.rpartition("/")[2]
        if name == "large":
            if len(self.seen) > 1 and self.status != 200:
                return web.Response(status=self.status, text="no")
            response = web.StreamResponse()
            response.content_type = "text/plain"
            if self.hold is None:  # a compressor would sit on the first half
                response.enable_compression(web.ContentCoding.gzip)
            await response.prepare(request)
            await response.write(LARGE[: len(LARGE) // 2])
            if self.hold and len(self.seen) > 1:
                await self.hold.wait()
            await response.write(LARGE[len(LARGE) // 2 :])
            return response
        if name == "broken":
            response = web.StreamResponse()
            response.content_length = 1000
            response.content_type = "text/plain"
            await response.prepare(request)
            await response.write(b"half of it")
            request.transport.close()
            return response
        if name == "brotli":
            headers = {"Content-Encoding": "br"}
            return web.Response(body=b"\x8b\x03\x80hello\n\x03", headers=headers)
        if name == "binary":
            return web.Response(body=b"\x00\x01\x02" * 10, content_type="image/png")
        return web.Response(
            body=gzip.compress(json.dumps(REPORT).encode()),
            content_type="application/json",
            headers={"Content-Encoding": "gzip"},
        )


@pytest.fixture
async def backend():
    server = Backend()
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", server.answer)
    runner = web.AppRunner(app, shutdown_timeout=1)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    server.url = f"http://127.0.0.1:{runner.addresses[0][1]}"
    yield server
    if server.hold:
        server.hold.set()
    await runner.cleanup()


@pytest.fixture
def person(tmp_path, monkeypatch) -> Path:
    """A home folder of its own, with a Downloads in it."""
    home = tmp_path / "person"
    (home / "Downloads").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home


@pytest.fixture
def store(tmp_path, monkeypatch, backend, person) -> Store:
    monkeypatch.setenv("PREHOLE_MOTION", "0")
    store = Store(Home(tmp_path / "home"))
    store.create(Profile(name="Echo", url=backend.url), assign_port=False)
    return store


async def until(pilot, condition, timeout: float = 20) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        await pilot.pause(0.05)


async def fetch(app, pilot, path: str, method: str = "GET", **body) -> Exchange:
    await until(pilot, lambda: "echo" in app.supervisor.proxies)
    proxy = app.supervisor.proxies["echo"]
    pair = aiohttp.encode_basic_auth(proxy.secrets.local_user, proxy.secrets.local_password)
    async with (
        aiohttp.ClientSession(headers={"Authorization": pair}) as session,
        session.request(method, proxy.url + path, **body) as answer,
    ):
        with contextlib.suppress(aiohttp.ClientPayloadError):
            await answer.read()
    await until(pilot, lambda: proxy.history[-1].done)
    return proxy.history[-1]


async def inspect(app, pilot, exchange: object) -> Request:
    app.dig("echo")
    app.inspect("echo", exchange)
    await until(pilot, lambda: isinstance(app.screen, Request) and app.screen.focused)
    return app.screen


def said(app) -> list[str]:
    return [n.message for n in app._notifications]


def shown(app, which: str) -> str:
    return str(app.screen.query_one(f"#{which} Static", Static).render())


async def saving(app, pilot) -> SaveAs:
    await pilot.press("s")
    await until(pilot, lambda: isinstance(app.screen, SaveAs) and app.screen.focused)
    return app.screen


def problem(app) -> str:
    return str(app.screen.query_one("#said", Static).render())


async def test_copies_the_side_that_has_the_focus(store):
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        exchange = await fetch(app, pilot, "/api/report", "POST", json={"limit": 1})
        screen = await inspect(app, pilot, exchange)
        assert screen.focused.id == "response"
        await pilot.press("c")
        assert app.clipboard == json.dumps(REPORT)  # unzipped, not pretty printed
        assert said(app)[-1] == f"response body copied, {len(app.clipboard)} B"

        await pilot.press("left")
        assert screen.focused.id == "request"
        await pilot.press("c")
        assert app.clipboard == '{"limit": 1}'
        await pilot.press("C")
        first, *headers = app.clipboard.split("\n\n")[0].split("\n")
        assert first == "POST /api/report HTTP/1.1" and "Authorization: Basic ••••" in headers
        assert app.clipboard.endswith('\n\n{"limit": 1}')

        await pilot.press("right", "C")
        assert app.clipboard.startswith("HTTP/1.1 200 OK\n")
        assert app.clipboard.endswith("\n\n" + json.dumps(REPORT))
        assert said(app)[-1].startswith("response headers and body copied")


async def test_the_keys_fit_80_columns(store):
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        screen = await inspect(app, pilot, await fetch(app, pilot, "/api/report"))
        for press in ((), ("b",)):
            await pilot.press(*press)
            await pilot.pause()
            bar = app.screen.query_one(KeyBar)
            assert {"c", "s"} <= {key for key, _ in bar.keys}
            assert bar.render().cell_len <= bar.content_size.width + 3  # the last gap
        assert isinstance(app.screen, Bytes) and screen is not app.screen


async def test_a_binary_body_is_saved_and_not_copied(store, person):
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await inspect(app, pilot, await fetch(app, pilot, "/img/binary"))
        app.copy_to_clipboard("as it was")
        await pilot.press("c")
        assert app.clipboard == "as it was" and "s saves it" in said(app)[-1]

        dialog = await saving(app, pilot)
        assert dialog.query_one(Input).value == str(Path("~") / "Downloads" / "binary.png")
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Request))
        assert (person / "Downloads" / "binary.png").read_bytes() == b"\x00\x01\x02" * 10
        assert "response body saved to" in said(app)[-1]


async def test_a_file_is_not_overwritten_without_a_yes(store, person):
    target = person / "Downloads" / "report.json"
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await inspect(app, pilot, await fetch(app, pilot, "/api/report"))
        dialog = await saving(app, pilot)
        target.write_text("mine")  # not there when the name was offered
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Confirm) and app.focused)
        await pilot.press("enter")  # no is on the focus
        await until(pilot, lambda: app.screen is dialog)
        assert target.read_text() == "mine"

        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Confirm) and app.focused)
        await pilot.press("right", "enter")
        await until(pilot, lambda: isinstance(app.screen, Request))
        assert json.loads(target.read_bytes()) == REPORT
        dialog = await saving(app, pilot)
        assert dialog.query_one(Input).value.endswith("report-2.json")


async def test_an_error_is_said_in_place(store, person):
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await inspect(app, pilot, await fetch(app, pilot, "/api/report"))
        dialog = await saving(app, pilot)
        field = dialog.query_one(Input)
        for typed, why in (
            ("", "say where"),
            (str(person), "that is a folder"),
            (str(person / "none" / "x"), "there is no folder"),
        ):
            field.value = typed
            await pilot.press("enter")
            await until(pilot, lambda why=why: why in problem(app))
        assert app.screen is dialog
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, Request))


async def test_a_body_that_was_cut_says_so_everywhere(store, person):
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        exchange = await fetch(app, pilot, "/api/large")
        assert len(exchange.response_body.data) == MOST and exchange.response_body.truncated
        await inspect(app, pilot, exchange)
        await until(
            pilot, lambda: "cut off" in str(app.screen.query_one("#response Body", Shown).text)
        )
        lines = str(app.screen.query_one("#response Body", Shown).text).splitlines()
        line = " ".join(lines[-2:])
        assert "only the first 8.4 MB were kept" in line and "s saves it" in line
        await pilot.press("c")
        assert same(app.clipboard, LARGE[:MOST].decode())
        assert "only the first 8.4 MB were kept" in said(app)[-1]
        assert said(app)[-1].startswith("response body handed to the terminal")
        assert said(app)[-1].endswith("s saves it")

        await saving(app, pilot)
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Request))
        assert same((person / "Downloads" / "large.txt").read_bytes(), LARGE[:MOST])
        assert "only the first" in said(app)[-1]


async def test_a_read_is_sent_again_to_save_all_of_it(store, person, backend):
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await inspect(app, pilot, await fetch(app, pilot, "/api/large"))
        dialog = await saving(app, pilot)
        dialog.query_one("#again").focus()
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Request))
        assert same((person / "Downloads" / "large.txt").read_bytes(), LARGE)
        assert backend.seen == ["GET", "GET"]
        assert "only the first" not in said(app)[-1]
        assert names_in(person / "Downloads") == ["large.txt"]


async def test_sending_again_can_be_stopped_and_leaves_nothing(store, person, backend):
    backend.hold = asyncio.Event()
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await inspect(app, pilot, await fetch(app, pilot, "/api/large"))
        dialog = await saving(app, pilot)
        dialog.query_one("#again").focus()
        await pilot.press("enter")
        await until(pilot, lambda: "esc stops it" in problem(app))
        assert dialog.busy
        await pilot.press("escape")
        await until(pilot, lambda: not names_in(person / "Downloads"))
        assert app.screen is dialog and "nothing saved" in problem(app)
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, Request))


async def test_an_answer_that_is_not_2xx_is_not_saved(store, person, backend):
    backend.status = 503
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await inspect(app, pilot, await fetch(app, pilot, "/api/large"))
        dialog = await saving(app, pilot)
        dialog.query_one("#again").focus()
        await pilot.press("enter")
        await until(pilot, lambda: "503: nothing saved" in problem(app))
        assert names_in(person / "Downloads") == []


async def test_a_write_is_never_offered_to_be_sent_again(store):
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await inspect(app, pilot, await fetch(app, pilot, "/api/large", "POST"))
        dialog = await saving(app, pilot)
        assert not dialog.query("#again")


async def test_bytes_takes_out_the_side_it_shows(store, person):
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        exchange = await fetch(app, pilot, "/api/report", "POST", json={"limit": 2})
        await inspect(app, pilot, exchange)
        await pilot.press("b")
        await until(pilot, lambda: isinstance(app.screen, Bytes) and app.focused)
        await pilot.press("left", "c")
        assert app.clipboard == '{"limit": 2}'
        await saving(app, pilot)
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Bytes))
        assert (person / "Downloads" / "report.json").read_bytes() == b'{"limit": 2}'


async def test_what_was_never_captured_says_how_to_get_it(store):
    from datetime import datetime

    from prehole.logs.access import AccessEntry

    entry = AccessEntry(
        client="127.0.0.1",
        user="",
        time=datetime.now(),
        method="GET",
        target="/x",
        status=200,
        size=12,
        agent="",
        referer="",
        http_version="1.1",
        duration_ms=1,
        verdict="forwarded",
    )
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: "echo" in app.supervisor.proxies)
        await inspect(app, pilot, entry)
        for key in ("c", "C", "s"):
            app._notifications.clear()
            await pilot.press(key)
            await until(pilot, lambda: bool(said(app)))
            assert "record bodies" in said(app)[-1]
        assert isinstance(app.screen, Request)
        assert not app.screen.query(TrafficList)


def clipboard(folder: Path, script: str) -> SystemClipboard:
    program = folder / "xclip"
    program.write_text(f"#!/bin/sh\n{script}\n")
    program.chmod(0o755)
    environ = {"PATH": f"{folder}:/bin:/usr/bin", "DISPLAY": ":0", "OUT": str(folder)}
    return SystemClipboard(environ, "linux", "6", timeout=5)


async def test_a_headless_app_leaves_the_clipboard_alone(store):
    app = PreholeApp(store)
    async with app.run_test():
        assert app.system_clipboard is None


@UNIX
async def test_the_system_clipboard_takes_it(store, tmp_path):
    app = PreholeApp(store)
    async with app.run_test() as pilot:
        app.system_clipboard = clipboard(tmp_path, 'cat > "$OUT/got"')
        app.copy("x" * 500_000, "response body")
        assert same(app.clipboard, "x" * 500_000)  # at once
        await until(pilot, lambda: bool(said(app)))
        assert said(app) == ["response body copied"]
        assert same((tmp_path / "got").read_text(), "x" * 500_000)


@UNIX
async def test_what_the_system_refuses_goes_to_the_terminal(store, tmp_path):
    app = PreholeApp(store)
    async with app.run_test() as pilot:
        app.system_clipboard = clipboard(tmp_path, "exit 1")
        app.copy("small", "one")
        await until(pilot, lambda: bool(said(app)))
        assert said(app)[-1] == "one copied"
        app.copy("x" * 500_000, "two")
        await until(pilot, lambda: len(said(app)) == 2)
        assert said(app)[-1] == "two handed to the terminal, which may refuse that much"


@UNIX
async def test_a_later_copy_wins_over_an_earlier_slow_one(store, tmp_path):
    app = PreholeApp(store)
    async with app.run_test() as pilot:
        # the first waits for the second to have been asked for
        app.system_clipboard = clipboard(
            tmp_path,
            't=$(cat); if [ "$t" = one ]; then touch "$OUT/in"; '
            'while [ ! -e "$OUT/go" ]; do sleep 0.05; done; fi; printf %s "$t" > "$OUT/got"',
        )
        app.copy("one", "one")
        await until(pilot, (tmp_path / "in").exists)
        app.copy("two", "two")
        (tmp_path / "go").touch()
        await until(pilot, lambda: bool(said(app)))
        assert (tmp_path / "got").read_text() == "two"
        assert said(app) == ["two copied"]


@UNIX
async def test_the_terminal_is_asked_when_the_system_refuses(store, tmp_path, monkeypatch):
    app = PreholeApp(store)
    async with app.run_test() as pilot:
        written: list[str] = []
        monkeypatch.setattr(app._driver, "write", written.append)
        app.system_clipboard = clipboard(tmp_path, "exit 1")
        app.copy("small", "one")
        await until(pilot, lambda: bool(said(app)))
        assert any("\x1b]52;c;c21hbGw=" in w for w in written)
        written.clear()
        app.OSC_MOST = 1000
        app.copy("x" * 1001, "two", if_refused="s saves it")
        await until(pilot, lambda: len(said(app)) == 2)
        assert said(app)[-1] == "not copied: two is more than a terminal can take. s saves it"
        assert not any("]52;" in w for w in written)


def about(app) -> list[str]:
    """What was said about a body, and not about something found."""
    return [m for m in said(app) if " body " in m]


async def test_an_answer_that_broke_off_says_so(store, person, backend):
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await inspect(app, pilot, await fetch(app, pilot, "/broken"))
        shown = screen.query_one("#response").query_one(Shown)
        words = "it broke off before the end"
        await until(pilot, lambda: words in "\n".join(line.plain for line in shown.lines))
        copy_body(screen, screen.shot, "response")
        await until(pilot, lambda: bool(about(app)))
        assert about(app)[-1] == f"response body copied ({words})"
        save_body(screen, screen.shot, "echo", "response")
        await until(pilot, lambda: isinstance(app.screen, SaveAs) and app.focused)
        assert app.screen.query("#again")  # it may well arrive whole the next time
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Request))
        assert about(app)[-1].endswith("(it broke off before the end)")


async def test_what_cannot_be_unpacked_is_not_passed_off_as_text(store, person):
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        packed = b"\x8b\x03\x80hello\n\x03"
        shot = Shot("#1", "GET", "/report.json", 200)
        shot.response = Side(
            [("Content-Encoding", "br"), ("Content-Type", "application/json")], packed, 10
        )
        screen = await inspect(app, pilot, await fetch(app, pilot, "/x"))
        copy_body(screen, shot, "response")
        await until(pilot, lambda: bool(about(app)))
        assert about(app)[-1].startswith("the response body is br-compressed, which prehole cannot")
        save_body(screen, shot, "echo", "response")
        await until(pilot, lambda: isinstance(app.screen, SaveAs) and app.focused)
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Request))
        assert "still br-compressed" in about(app)[-1].lower()
        assert (person / "Downloads" / "report.json.br").read_bytes() == packed


async def test_a_body_that_unpacks_to_too_much_says_so_and_stays_off_the_loop(store, monkeypatch):
    monkeypatch.setattr("prehole.tui.request._WHOLE_LIMIT", 2 * 1024 * 1024)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        shot = Shot("#1", "GET", "/zeros", 200)
        body = gzip.compress(b"0" * (3 * 1024 * 1024))
        shot.response = Side([("Content-Encoding", "gzip")], body, len(body))
        screen = await inspect(app, pilot, await fetch(app, pilot, "/x"))
        copy_body(screen, shot, "response")
        assert not about(app)  # not yet: it is unpacked in a thread
        await until(pilot, lambda: bool(about(app)))
        assert "only the first 2.1 MB of it, which unpacks to more" in about(app)[-1]
        assert len(app.clipboard) == 2 * 1024 * 1024
        save_body(screen, shot, "echo", "response")
        await until(pilot, lambda: isinstance(app.screen, SaveAs) and app.focused)
        assert app.screen.query("#again")
        assert "unpacks to more" in app.screen.warning


async def test_masked_credentials_are_mentioned(store):
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: "echo" in app.supervisor.proxies)
        secret = app.supervisor.proxies["echo"].secrets.local_password
        exchange = await fetch(app, pilot, "/x", "POST", data=f"key={secret}")
        screen = await inspect(app, pilot, exchange)
        copy_body(screen, screen.shot, "request")
        await until(pilot, lambda: bool(about(app)))
        assert about(app)[-1].endswith(", credentials masked")
        assert secret not in app.clipboard


@UNIX
async def test_only_an_ordinary_file_is_replaced(store, person):
    downloads = person / "Downloads"
    os.mkfifo(downloads / "pipe")
    (downloads / "real").write_text("old")
    (downloads / "link").symlink_to(downloads / "real")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await inspect(app, pilot, await fetch(app, pilot, "/x"))
        save_body(screen, screen.shot, "echo", "response")
        await until(pilot, lambda: isinstance(app.screen, SaveAs) and app.focused)
        app.screen.query_one("#path", Input).value = str(downloads / "pipe")
        await pilot.press("enter")
        reason = app.screen.query_one("#said", Static)
        await until(pilot, lambda: "not an ordinary file" in str(reason.render()))
        assert (downloads / "pipe").is_fifo()
        app.screen.query_one("#path", Input).value = str(downloads / "link")
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Confirm) and app.screen.focused)
        await pilot.press("right", "enter")
        await until(pilot, lambda: isinstance(app.screen, Request))
        assert (downloads / "link").is_symlink()
        assert json.loads((downloads / "real").read_bytes()) == REPORT

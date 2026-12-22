"""The surface: the real app, a real supervisor and a real backend."""

from __future__ import annotations

import asyncio
import socket
import time

import aiohttp
import pytest
from aiohttp import web
from textual.widget import Widget
from textual.widgets import Static

from prehole.engine.events import Event, EventKind, Exchange
from prehole.engine.server import ProxyState
from prehole.paths import Home
from prehole.profile import Headers, LocalAuth, OAuth, Policy, Profile
from prehole.secrets import Secrets, Token
from prehole.shell import assign, current
from prehole.store import Store
from prehole.tui import card as cards
from prehole.tui.app import PreholeApp
from prehole.tui.base import KeyBar
from prehole.tui.card import BrokenCard, ProxyCard
from prehole.tui.commands import commands
from prehole.tui.guide import Guide
from prehole.tui.hole import Hole
from prehole.tui.lane import Lane
from prehole.tui.notes import NOTES, FieldNotes, find, found
from prehole.tui.surface import TIPS, Surface


@pytest.fixture
async def backend():
    async def answer(request: web.Request) -> web.Response:
        return web.json_response({"ok": True})

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", answer)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    yield f"http://127.0.0.1:{runner.addresses[0][1]}"
    await runner.cleanup()


@pytest.fixture
def store(tmp_path):
    return Store(Home(tmp_path / "home"))


def add(store: Store, name: str, url: str, *, fixed_port: bool = False, **fields) -> str:
    """A profile on a port picked at each start, so tests running side by side never clash."""
    fields.setdefault("local_auth", LocalAuth(mode="none"))
    return store.create(Profile(name=name, url=url, **fields), assign_port=fixed_port)


async def until(pilot, condition, timeout: float = 5) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        await pilot.pause(0.05)


def surface_of(app: PreholeApp) -> Surface:
    return next(s for s in app.screen_stack if isinstance(s, Surface))


def listening(port: int) -> bool:
    with socket.socket() as sock:
        sock.settimeout(0.3)  # Windows tries a refused port again for two seconds
        return sock.connect_ex(("127.0.0.1", port)) == 0


def focused(app: PreholeApp) -> Widget:
    widget = app.screen.focused
    assert widget is not None
    return widget


def text_of(widget: Widget) -> str:
    return str(widget.render())


def shows(app: PreholeApp, there: type[Widget], gone: type[Widget]) -> bool:
    return bool(app.screen.query(there)) and not app.screen.query(gone)


async def call(url: str, method: str = "GET") -> int:
    async with aiohttp.ClientSession() as session, session.request(method, url) as response:
        await response.read()
        return response.status


async def test_first_start_has_a_hole_and_no_tables(store):
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        screen = surface_of(app)
        assert screen.query_one("#first").display
        assert not screen.query_one("#main").display
        hole = screen.query_one("#deep", Hole)
        assert hole.size.height >= 10
        # centred, give or take a column
        assert abs((hole.region.x + hole.region.right) - 80) <= 2
        assert screen.query_one(KeyBar).keys[0] == ("enter", "start")
        await pilot.press("enter")
        await pilot.pause()
        assert type(app.screen).__name__ == "Wizard"


async def test_the_first_proxy_replaces_the_first_start(store, backend):
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        add(store, "Alpha", backend)
        await app.supervisor.refresh()
        screen = surface_of(app)
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        assert screen.query_one("#main").display
        assert not screen.query_one("#first").display


async def test_moving_and_digging(store, backend):
    first = add(store, "Alpha", backend)
    second = add(store, "Beta", backend)
    app = PreholeApp(store)
    dug = []
    app.dig = lambda slug, tab="traffic": dug.append((slug, tab))
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        assert getattr(app.focused, "slug", "") == first
        await pilot.press("down", "enter", "e", "up", "enter")
        await pilot.press("escape")  # nothing above the surface
        assert dug == [(second, "traffic"), (second, "settings"), (first, "traffic")]
        assert isinstance(app.screen, Surface)


async def test_space_shuts_and_opens_at_once(store, backend):
    slug = add(store, "Alpha", backend, fixed_port=True)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        port = app.supervisor.proxies[slug].port
        assert listening(port)
        await pilot.press("space")
        await until(pilot, lambda: not listening(port), timeout=1)
        assert store.load(slug).enabled is False
        screen = surface_of(app)
        await until(pilot, lambda: focused(app).has_class("shut"))
        assert focused(app).outer_size.height == 4  # two lines and the border
        assert ("space", "open") in screen.query_one(KeyBar).keys
        await pilot.press("space")
        await until(pilot, lambda: listening(port), timeout=2)
        await until(pilot, lambda: not focused(app).has_class("shut"))


async def test_read_only_toggles_and_refuses(store, backend):
    slug = add(store, "Alpha", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        url = app.supervisor.proxies[slug].url
        assert await call(url, "DELETE") == 200
        await pilot.press("r")
        await until(pilot, lambda: app.supervisor.proxies[slug].profile.policy.read_only)
        await until(pilot, lambda: "read-only" in str(focused(app).border_title))
        assert await call(url, "DELETE") == 403
        stats = app.supervisor.proxies[slug].stats
        line = str(cards.stats_line(app.supervisor.proxies[slug], 100))
        assert stats.denied == 1
        assert "1 refused" in line
        assert "read-only" in found(store.home)
        await pilot.press("r")
        await until(pilot, lambda: not store.load(slug).policy.read_only)


async def test_a_refusal_never_passes_the_hole(store, backend, monkeypatch):
    slug = add(store, "Alpha", backend, policy=Policy(read_only=True))
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        lane = focused(app).query_one(Lane)
        sent: list[bool] = []
        original = lane.send

        def send(key: int, colour: str, *, refused: bool = False) -> None:
            sent.append(refused)
            original(key, colour, refused=refused)

        monkeypatch.setattr(lane, "send", send)
        url = app.supervisor.proxies[slug].url
        await call(url, "POST")
        await call(url, "GET")
        await until(pilot, lambda: len(sent) == 2)
        assert sent == [True, False]
        total = surface_of(app).query_one("#totals", Static)
        await until(pilot, lambda: "2 requests" in text_of(total))
        assert "1 refused" in text_of(total)


async def test_duplicate_and_remove_with_a_question(store, backend):
    add(store, "Alpha", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        await pilot.press("d")
        await until(pilot, lambda: len(app.screen.query(ProxyCard)) == 2)
        screen = surface_of(app)
        await until(pilot, lambda: getattr(screen.focused, "slug", "") == "alpha-copy")

        await pilot.press("delete")
        await until(pilot, lambda: type(app.screen).__name__ == "Confirm" and app.focused)
        await pilot.press("enter")  # "cancel" has the focus
        await until(pilot, lambda: app.screen is screen)
        assert store.slugs() == ["alpha", "alpha-copy"]

        await pilot.press("delete")
        await until(pilot, lambda: type(app.screen).__name__ == "Confirm" and app.focused)
        await pilot.click("#yes")
        await until(pilot, lambda: store.slugs() == ["alpha"])
        await until(pilot, lambda: len(screen.query(ProxyCard)) == 1)
        await until(pilot, lambda: getattr(screen.focused, "slug", "") == "alpha")


async def test_connect_copies_the_variables_and_share_holds_no_secret(store, backend):
    slug = add(store, "Alpha", backend, local_auth=LocalAuth(mode="basic"))
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        await pilot.press("c")
        secrets = store.secrets(slug)
        expected = assign("PREHOLE_PASSWORD", secrets.local_password, current())
        assert expected in app.clipboard.splitlines()
        await pilot.press("s")
        await until(pilot, lambda: type(app.screen).__name__ == "Info")
        await pilot.press("c")
        assert app.clipboard.startswith("prehole:")
        assert secrets.local_password not in store.export_text(slug)


async def test_a_broken_file_is_shown_and_can_be_removed(store):
    path = store.home.profiles / "oops.toml"
    path.write_text("url = \n")
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, BrokenCard))
        broken = focused(app)
        assert "not valid TOML" in text_of(broken.query_one("#second"))
        assert "oops.toml" in text_of(broken.query_one("#third"))
        await pilot.press("c")
        assert app.clipboard == str(path)

        path.write_text('url = "http://127.0.0.1:1"\n')  # repaired: a card takes its place
        await until(pilot, lambda: shows(app, ProxyCard, BrokenCard))
        path.write_text("url = \n")
        await until(pilot, lambda: bool(app.screen.query(BrokenCard)))
        app.screen.query_one(BrokenCard).focus()
        await pilot.press("delete")
        await until(pilot, lambda: type(app.screen).__name__ == "Confirm" and app.focused)
        await pilot.click("#yes")
        await until(pilot, lambda: not store.slugs())
        await until(pilot, lambda: surface_of(app).query_one("#first").display)


async def test_a_taken_port_says_what_to_do(store, backend):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        profile = Profile(name="Alpha", url=backend)
        profile.listen.port = taken.getsockname()[1]
        slug = store.create(profile)
        app = PreholeApp(store)
        async with app.run_test(size=(120, 36)) as pilot:
            await until(pilot, lambda: isinstance(app.focused, ProxyCard))
            assert app.supervisor.proxies[slug].state is ProxyState.ERROR
            said = text_of(focused(app).query_one("#second"))
            assert "already in use" in said
            assert "press e" in said


async def test_token_lines(store, backend):
    now = time.time()
    oauth = OAuth(issuer="http://127.0.0.1:1/realm")
    fresh = Token(access_token="a.b.c", refresh_token="r", expires_at=now + 290)
    slugs = [
        store.create(Profile(name="in", url=backend, oauth=oauth), Secrets(token=fresh)),
        store.create(
            Profile(name="soon", url=backend, oauth=oauth),
            Secrets(token=Token(access_token="a.b.c", expires_at=now + 120)),
        ),
        add(store, "out", backend, oauth=oauth),
        add(store, "needs", backend, headers=Headers(set={"X-Key": "{secret:api_key}"})),
        add(store, "open", backend),
    ]
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        said = [str(cards.token_line(app.supervisor.proxies[s], now)) for s in slugs]
    assert said[0] == "● signed in · renews in 4m"
    assert said[1] == "● signed in · sign in again within 2m"
    assert said[2] == "◌ needs you: press l to sign in"
    assert said[3] == "✕ needs its key: press e"
    assert said[4] == "· no sign-in needed"


@pytest.mark.parametrize("size", [(80, 24), (100, 30), (120, 36), (200, 50)])
async def test_nothing_overflows(store, size):
    long = "a-very-long-host-name-that-never-ends.internal.platform.example.org"
    add(
        store,
        "A very long friendly name for a backend that goes on, and on, and on for ever",
        f"https://{long}/and/a/long/base/path/too",
        oauth=OAuth(issuer=f"https://{long}/realm"),
        policy=Policy(read_only=True),
    )
    add(store, "shut", f"https://{long}/x", enabled=False)
    (store.home.profiles / "oops.toml").write_text("url = \n")
    app = PreholeApp(store)
    async with app.run_test(size=size) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        await pilot.pause(0.2)
        screen = surface_of(app)
        assert screen.query_one("#left").display is (size[0] >= 100)
        assert screen.query_one("#cards").max_scroll_x == 0
        for card in screen.query(ProxyCard):
            assert card.region.right <= size[0]
            for line in card.query("_Line, Lane"):
                if line.display:
                    assert line.region.right <= card.content_region.right
            near = card.query_one("#near")
            assert near.size.width >= len(str(near.render()))
            assert str(card.query_one("#far").render()).count("…") <= 1
        bar = screen.query_one(KeyBar)
        assert bar.render().cell_len <= bar.content_size.width


async def test_a_flood_stays_responsive(store, backend):
    slug = add(store, "Alpha", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        proxy = app.supervisor.proxies[slug]
        started = time.monotonic()
        for _ in range(1000):
            exchange = Exchange(profile=slug, method="GET", target="/x", status=200)
            for kind in (EventKind.STARTED, EventKind.FINISHED):
                if kind is EventKind.FINISHED:
                    exchange.duration_ms = 3
                proxy._publish(Event(kind, slug, exchange=exchange))
        await pilot.press("question_mark")
        await until(pilot, lambda: isinstance(app.screen, Guide))
        await pilot.press("escape")
        assert time.monotonic() - started < 4
        total = surface_of(app).query_one("#totals", Static)
        await until(pilot, lambda: "1,000 requests" in text_of(total))
        assert len(focused(app).query_one(Lane)._runners) <= Lane.MAX_RUNNERS


async def test_real_traffic_flows(store, backend):
    slug = add(store, "Alpha", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        url = app.supervisor.proxies[slug].url
        await asyncio.gather(*(call(url) for _ in range(50)))
        total = surface_of(app).query_one("#totals", Static)
        await until(pilot, lambda: "50 requests" in text_of(total))


async def test_guide_notes_and_motion(store, backend):
    add(store, "Alpha", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        await pilot.press("question_mark")
        await until(pilot, lambda: isinstance(app.screen, Guide))
        guide = app.screen
        assert isinstance(guide, Guide)
        groups = dict(guide.groups())
        assert ("space", "open or shut") in groups["this proxy"]
        assert ("n", "new proxy") in groups["on this screen"]
        await pilot.press("question_mark")
        await until(pilot, lambda: isinstance(app.screen, Surface))
        await pilot.press("m")
        assert app.motion is False
        await pilot.press("F")
        await until(pilot, lambda: isinstance(app.screen, FieldNotes))
        assert found(store.home) == {"motion"}
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, Surface))


async def test_the_palette_knows_every_proxy(store, backend):
    add(store, "Alpha", backend, oauth=OAuth(issuer="http://127.0.0.1:1/realm"))
    add(store, "Beta", backend, enabled=False)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        titles = [title for title, _, _ in commands(app)]
        assert "Alpha: sign in" in titles
        assert "Alpha: shut" in titles
        assert "Beta: open" in titles
        assert "Beta: sign in" not in titles
        await pilot.press("ctrl+p")
        await pilot.press(*"betaopen")
        await pilot.pause(0.5)
        await pilot.press("enter")
        await until(pilot, lambda: app.supervisor.proxies["beta"].state is ProxyState.RUNNING)


def test_a_note_is_found_once(tmp_path):
    home = Home(tmp_path).ensure()
    note = find(home, "share")
    assert note is not None
    assert note.name == "spare map"
    assert find(home, "share") is None
    assert find(home, "no such thing") is None
    assert len(NOTES) == 12
    (home.root / "finds.json").write_text("{nonsense")
    assert found(home) == set()


def test_small_things():
    assert cards.shorten("abcdefghij", 7) == "abc…hij"
    assert cards.shorten("abc", 7) == "abc"
    assert str(cards.sparkline([0, 1, 8])) == "▁▂█"
    assert len(TIPS) == 12
    assert all(len(line) <= 32 for tip in TIPS for line in tip.split("\n"))


async def test_news_while_a_screen_is_built_or_taken_down_is_harmless(store, backend, monkeypatch):
    """The timer that delivers news runs on its own, and may fire at any moment."""

    deliver = PreholeApp._deliver

    def with_news(app: PreholeApp) -> None:
        app._waiting += [Event(EventKind.PROXY, slug) for slug in app.supervisor.proxies]
        deliver(app)

    monkeypatch.setattr(PreholeApp, "FPS", 120)
    monkeypatch.setattr(PreholeApp, "_deliver", with_news)
    for name in ("Alpha", "Beta", "Gamma"):
        add(store, name, backend)
    for _ in range(2):
        app = PreholeApp(store)
        async with app.run_test(size=(120, 36)) as pilot:
            await until(pilot, lambda app=app: isinstance(app.focused, ProxyCard))
            await pilot.press("enter")
            await until(pilot, lambda app=app: type(app.screen).__name__ == "Dig")

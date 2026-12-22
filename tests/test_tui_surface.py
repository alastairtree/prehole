"""The surface: the real app, a real supervisor and a real backend."""

from __future__ import annotations

import asyncio
import socket
import time

import aiohttp
import pytest
from aiohttp import web
from textual.widget import Widget
from textual.widgets import Input, OptionList, Static, TabbedContent, TextArea

from prehole.engine.events import Event, EventKind, Exchange
from prehole.engine.server import ProxyState
from prehole.paths import Home
from prehole.profile import Headers, LocalAuth, Logging, OAuth, Policy, Profile
from prehole.secrets import Secrets, Token
from prehole.shell import assign, current
from prehole.store import Store
from prehole.tui import card as cards
from prehole.tui.app import PreholeApp
from prehole.tui.base import KeyBar
from prehole.tui.card import BrokenCard, ProxyCard
from prehole.tui.commands import commands, here
from prehole.tui.dialogs import Confirm, Info
from prehole.tui.dig import Dig
from prehole.tui.exploration import FINDS, ExplorationGuide, find, found
from prehole.tui.guide import Guide
from prehole.tui.hole import Hole
from prehole.tui.lane import Lane
from prehole.tui.settings import Field
from prehole.tui.surface import TIPS, Surface
from prehole.tui.traffic import TrafficList
from prehole.tui.wizard import Wizard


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
        # two lines and the border, once the screen is laid out again
        await until(pilot, lambda: focused(app).outer_size.height == 4)
        await until(pilot, lambda: ("space", "open") in screen.query_one(KeyBar).keys)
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
        await until(
            pilot,
            lambda: (
                isinstance(app.screen, Confirm)
                and any(button.region.size for button in app.screen.query("#yes"))
            ),
        )
        assert await pilot.click("#yes")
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
        await until(
            pilot,
            lambda: (
                isinstance(app.screen, Confirm)
                and any(button.region.size for button in app.screen.query("#yes"))
            ),
        )
        assert await pilot.click("#yes")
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
    # about the screen: without the access log, which writes 1000 lines at the disk's own pace
    slug = add(store, "Alpha", backend, logging=Logging(access=False))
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
        await until(pilot, lambda: isinstance(app.screen, ExplorationGuide))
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
    assert len(FINDS) == 12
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


async def test_a_name_with_markup_or_escapes_is_only_a_name(store, backend):
    name = "api [/red] [@click=app.quit]x[/] \x1b]0;pwn\x07"
    slug = add(store, name, backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36), notifications=True) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        await until(pilot, lambda: "[/red]" in str(focused(app).border_title))
        title = str(focused(app).border_title)
        assert "\x1b" not in title
        await pilot.press("ctrl+p")
        await pilot.pause(0.3)
        await pilot.press("escape")
        await pilot.press("s")
        await until(pilot, lambda: isinstance(app.screen, Info))
        assert "[/red]" in str(app.screen.query_one(".dialog").border_title)
        await pilot.press("c")
        await pilot.press("escape", "r")  # the notification names it too
        await until(pilot, lambda: store.load(slug).policy.read_only)
        await until(pilot, lambda: len(app._notifications) >= 2)
        assert all("\x1b" not in note.message for note in app._notifications)


async def test_a_lane_rests_while_an_old_request_waits(store, backend):
    add(store, "Alpha", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        lane = focused(app).query_one(Lane)
        lane.send(1, "red")  # never answered
        lane.send(2, "red", refused=True)
        await until(pilot, lambda: len(lane._runners) == 1)
        await until(pilot, lambda: not lane._timer._active.is_set())


async def test_a_missing_key_is_asked_for_where_the_card_says(store, backend):
    add(store, "Alpha", backend, headers=Headers(set={"X-Key": "{secret:api_key}"}))
    add(store, "Beta", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        bar = surface_of(app).query_one(KeyBar)
        assert "needs its key: press l" in str(focused(app).query_one("#third").render())
        assert ("l", "add key") in bar.keys
        await pilot.press("down")
        await until(pilot, lambda: not {"add key", "sign in"} & {does for _, does in bar.keys})
        await pilot.press("up", "l")
        await until(pilot, lambda: isinstance(app.screen, Dig))
        assert app.screen.query_one(TabbedContent).active == "signin"


async def test_more_is_offered_only_where_it_works_and_arrows_click(store, backend):
    add(store, "Alpha", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        bar = surface_of(app).query_one(KeyBar)
        assert bar.keys[-1] == ("question_mark", "more")
        await pilot.press("n")
        await until(pilot, lambda: isinstance(app.screen, Wizard) and app.screen.focused)
        bar = app.screen.query_one(KeyBar)
        await until(pilot, lambda: ("question_mark", "more") not in bar.keys)
        options = app.screen.query_one("#recipes", OptionList)
        first = options.highlighted
        down = str(bar.render()).index("↓")
        await pilot.click(bar, offset=(down + 1, 0))  # the bar has a column of padding
        await until(pilot, lambda: options.highlighted != first)


async def test_digging_again_goes_to_the_level_that_is_open(store, backend):
    first = add(store, "Alpha", backend)
    second = add(store, "Beta", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))

        def digs() -> list[str]:
            return [s.slug for s in app.screen_stack if isinstance(s, Dig)]

        for slug in (first, first, second, second):
            app.dig(slug)
            await until(pilot, lambda slug=slug: digs() == [slug])
            await until(pilot, lambda: isinstance(app.focused, TrafficList))
        app.dig(second, "rules")
        await until(pilot, lambda: app.screen.query_one(TabbedContent).active == "rules")
        assert digs() == [second]


async def test_the_palette_offers_the_keys_of_where_you_are(store, backend):
    slug = add(store, "Alpha", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))

        def titles(screen) -> list[str]:
            return [t for t, _, _ in here(app, screen, screen.focused)]

        assert titles(app.screen) == ["new proxy"]  # the card's own are listed by name
        app.dig(slug)
        await until(pilot, lambda: isinstance(app.focused, TrafficList))
        assert {"filter", "another day", "follow the newest", "climb up"} <= set(titles(app.screen))
        await pilot.press("ctrl+p")
        await pilot.press(*"another day")
        await pilot.pause(0.5)
        await pilot.press("enter")
        await until(pilot, lambda: type(app.screen).__name__ == "Days")
        await pilot.press("escape")
        await pilot.press("ctrl+p")
        await pilot.press(*"filter")
        await pilot.pause(0.5)
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.focused, Input))


@pytest.mark.parametrize("key", ["ctrl+q", "q"])
async def test_quitting_saves_what_is_being_edited(store, backend, key):
    slug = add(store, "Alpha", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        app.dig(slug, "settings")
        await until(pilot, lambda: bool(app.screen.query("SettingsTab Field")))
        field = next(f for f in app.screen.query(Field) if f.setting.path == "logging.keep_days")
        box = field.query_one(Input)
        box.focus()
        box.value = "3"
        if key == "q":  # in a text field q is typed, so leave it for a switch first
            app.screen.query_one("SettingsTab Toggle").focus()
        await pilot.press(key)
        await until(pilot, lambda: not app.is_running)
    assert store.load(slug).logging.keep_days == 3


@pytest.mark.parametrize("tab", ["settings", "rules"])
async def test_quitting_asks_about_what_cannot_be_saved(store, backend, tab):
    slug = add(store, "Alpha", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        app.dig(slug, tab)
        wanted = "SettingsTab Field" if tab == "settings" else "TextArea"
        await until(pilot, lambda: bool(app.screen.query(wanted)))
        if tab == "settings":
            field = next(
                f for f in app.screen.query(Field) if f.setting.path == "logging.keep_days"
            )
            box = field.query_one(Input)
            box.focus()
            box.value = "-4"
        else:
            box = app.screen.query_one("#deny", TextArea)
            box.focus()
            box.text = "NONSENSE not-a-path"
        await pilot.press("ctrl+q")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        await pilot.press("escape")  # stay
        await until(pilot, lambda: app.screen.focused is box)
        await pilot.press("ctrl+q")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        await pilot.press("ctrl+q")  # and mean it
        await until(pilot, lambda: not app.is_running)


async def test_many_timers_leave_threads_for_others_and_end(store, backend):
    """On Windows each used to hold a thread of the pool that also looks up hosts."""
    add(store, "Alpha", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        for _ in range(60):
            app.set_interval(30, lambda: None)
        await pilot.pause()
        assert await asyncio.wait_for(asyncio.to_thread(lambda: "ran"), 5) == "ran"


async def test_a_long_rule_does_not_put_a_bar_under_the_list(store, backend):
    slug = add(store, "Alpha", backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        app.dig(slug, "rules")
        await until(pilot, lambda: bool(app.screen.query("RulesTab TextArea")))
        box = app.screen.query("RulesTab TextArea").first(TextArea)
        box.text = "GET /" + "long/" * 40
        await until(pilot, lambda: box.show_horizontal_scrollbar)
        assert box.scrollbar_size_horizontal == 0

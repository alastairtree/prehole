"""The frame around every screen: the header, the way back up, the hole's board and the docs."""

from __future__ import annotations

import time
import webbrowser

import pytest
from rich.color import Color, ColorSystem
from textual.widgets import Input, Static

from prehole import DOCS_URL, style
from prehole.paths import Home
from prehole.profile import LocalAuth, Profile
from prehole.store import Store
from prehole.tui import hole as holes
from prehole.tui.app import PreholeApp, _browse
from prehole.tui.base import DepthBar
from prehole.tui.commands import commands
from prehole.tui.dialogs import Confirm
from prehole.tui.dig import Dig
from prehole.tui.hole import Hole
from prehole.tui.settings import Field
from prehole.tui.surface import ALL_SHUT, DocsLink, Surface
from prehole.tui.where import Level, WhereAmI
from prehole.tui.xterm import GREYS, DarkGreys, dark_grey, rgb_of

BACKEND = "http://127.0.0.1:9"  # nothing is ever sent


@pytest.fixture
def store(tmp_path):
    return Store(Home(tmp_path / "home"))


def add(store: Store, name: str, **fields) -> str:
    fields.setdefault("local_auth", LocalAuth(mode="none"))
    return store.create(Profile(name=name, url=BACKEND, **fields), assign_port=False)


async def until(pilot, condition, timeout: float = 5) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        await pilot.pause(0.05)


async def dug(pilot, app: PreholeApp, slug: str, tab: str = "traffic") -> None:
    app.dig(slug, tab)
    await until(pilot, lambda: isinstance(app.screen, Dig) and app.screen.query(DepthBar))
    await pilot.pause()


async def editing(pilot, app: PreholeApp, label: str) -> Input:
    """Open alpha's settings with the focus in one of them."""
    await dug(pilot, app, "alpha", "settings")

    def box() -> Input:
        field = next(f for f in app.screen.query(Field) if f.setting.label == label)
        return field.query_one(Input)

    await until(pilot, lambda: app.screen.query(Field) and app.focused is not None)
    box().focus()
    await until(pilot, lambda: app.focused is box())
    return box()


def header(app: PreholeApp) -> str:
    return app.screen.query_one(DepthBar).render().plain


async def click_header(pilot, app: PreholeApp, word: str) -> None:
    text = header(app)
    await pilot.click(DepthBar, offset=(text.index(word) + 1, 0))  # 1: the bar's padding


# -- the header -------------------------------------------------------------------------------


async def test_the_surface_names_no_levels(store):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        assert header(app).startswith("◉ prehole ")
        assert "▸" not in header(app)
        assert "surface" not in header(app).removesuffix("▽ surface level")
        assert header(app).endswith("▽ surface level")
        await dug(pilot, app, "alpha")
        assert "surface ▸ Alpha" in header(app)
        assert header(app).endswith("▽ 1 level deep")


@pytest.mark.parametrize(("size", "gap"), [((120, 36), 1), ((80, 24), 0)])
async def test_the_header_stands_apart(store, size, gap):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        bar = app.screen.query_one(DepthBar)
        assert bar.styles.background.hex.lower() == style.BAR
        assert app.screen.query_one("#main").region.y == 1 + gap


@pytest.mark.parametrize("word", ["prehole", "surface"])
async def test_a_click_on_a_name_climbs_there(store, word):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        await dug(pilot, app, "alpha")
        await pilot.hover(DepthBar, offset=(header(app).index(word) + 1, 0))
        drawn = app.screen.query_one(DepthBar).render()
        assert any(str(span.style).endswith(style.RIM) for span in drawn.spans)
        await click_header(pilot, app, word)
        await until(pilot, lambda: isinstance(app.screen, Surface))


async def test_climbing_saves_the_field_being_edited(store):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        (await editing(pilot, app, "name")).value = "Renamed"
        await click_header(pilot, app, "surface")
        await until(pilot, lambda: isinstance(app.screen, Surface))
        assert store.load("alpha").name == "Renamed"


async def test_climbing_asks_before_losing_what_cannot_be_saved(store):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        (await editing(pilot, app, "backend address")).value = "not an address"
        dig = app.screen
        await click_header(pilot, app, "surface")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        await pilot.press("escape")  # stay
        await until(pilot, lambda: app.screen is dig)
        await click_header(pilot, app, "surface")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        await pilot.click("#yes")
        await until(pilot, lambda: isinstance(app.screen, Surface))
        assert store.load("alpha").url == BACKEND


# -- where am i -------------------------------------------------------------------------------


def rows(app: PreholeApp) -> list[tuple[str, bool, bool]]:
    """(name, can be climbed to, is here) for each level shown."""
    return [(row.level_name, row.has_class("above"), row.here) for row in app.screen.query(Level)]


@pytest.mark.parametrize("how", ["w", "click"])
async def test_where_am_i_shows_the_levels_and_climbs(store, how):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        await dug(pilot, app, "alpha")
        if how == "w":
            await pilot.press("w")
        else:
            await click_header(pilot, app, "▽")
        await until(pilot, lambda: isinstance(app.screen, WhereAmI) and app.focused is not None)
        assert rows(app) == [
            ("surface", True, False),
            ("Alpha", False, True),
            ("a request", False, False),
            ("bytes · bedrock", False, False),
        ]
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, Dig))
        await pilot.press("w")
        await until(pilot, lambda: isinstance(app.screen, WhereAmI) and app.focused is not None)
        await pilot.press("down")  # nothing to climb to down there
        assert isinstance(app.focused, Level) and app.focused.here
        await pilot.press("up", "enter")
        await until(pilot, lambda: isinstance(app.screen, Surface))


async def test_where_am_i_takes_a_click_and_the_palette_knows_it(store):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        assert "where am i" in [title for title, _, _ in commands(app)]
        app.new_proxy()
        await pilot.pause()
        app.action_where_am_i()
        await until(pilot, lambda: isinstance(app.screen, WhereAmI) and app.focused is not None)
        assert rows(app)[:2] == [("surface", True, False), ("new hole", False, True)]
        await pilot.click(Level)
        await until(pilot, lambda: isinstance(app.screen, Surface))


# -- the hole, shut ---------------------------------------------------------------------------


def board(hole: Hole) -> int:
    """How many pixels of the board are drawn."""
    hole._draw()
    face = holes._BOARD if hole._indexed else holes.rgb(style.TEXT)
    return sum(pixel == face for row in hole._canvas for pixel in row)


async def test_the_hole_shuts_when_nothing_is_open(store):
    add(store, "Alpha")
    add(store, "Beta", enabled=False)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        hole = app.screen.query_one("#hole", Hole)
        tip = app.screen.query_one("#tip", Static)
        assert not hole.closed and board(hole) == 0
        await app.supervisor.disable("alpha")
        await until(pilot, lambda: hole.shut == 1)  # it slides, then stays
        assert hole.closed and board(hole) > 50
        assert tip.render().plain == ALL_SHUT.plain
        hole.drop(style.TEAL)
        assert not hole._fallers
        await app.supervisor.enable("alpha")
        await until(pilot, lambda: hole.shut == 0)
        assert board(hole) == 0 and tip.render().plain != ALL_SHUT.plain


async def test_the_board_slides(store):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        hole = app.screen.query_one("#hole", Hole)
        hole._timer.pause()  # this test is the clock
        await app.supervisor.disable("alpha")
        await until(pilot, lambda: hole.closed)
        hole.advance(Hole.SLIDE / 2)
        assert hole.shut == pytest.approx(0.5)
        half = board(hole)
        hole.advance(Hole.SLIDE)
        assert 0 < half < board(hole)
        still = hole._time
        hole.advance(1)
        assert hole._time == still  # the swirl has stopped


@pytest.mark.parametrize("motion", [True, False])
async def test_a_hole_shut_from_the_start_does_not_slide(store, monkeypatch, motion):
    monkeypatch.setenv("PREHOLE_MOTION", "1" if motion else "0")
    add(store, "Alpha", enabled=False)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        assert app.screen.query_one("#hole", Hole).shut == 1


async def test_a_broken_proxy_is_not_open(store):
    add(store, "Alpha", headers={"set": {"X-Key": "{env:PREHOLE_NO_SUCH}"}})
    taken = add(store, "Beta", listen={"port": 1})  # a port nobody may have
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        await app.supervisor.disable("alpha")
        hole = app.screen.query_one("#hole", Hole)
        if app.supervisor.proxies[taken].error:  # root may listen anywhere
            await until(pilot, lambda: hole.closed)


# -- 256 colours ------------------------------------------------------------------------------


def test_the_colours_picked_for_256_are_kept_as_picked():
    """Rich rounds again on the way out: every colour chosen must round to itself."""
    chosen = {*holes.RAMP, *holes.LIP, *holes.SHUT_LIP, *GREYS.values()}
    chosen |= {index for trail in holes._TRAILS.values() for index in trail}
    for index in chosen - {16}:
        out = Color.from_rgb(*rgb_of(index)).downgrade(ColorSystem.EIGHT_BIT)
        assert out.number == index


def test_the_frame_stays_visible_in_256_colours():
    steps = [dark_grey(holes.rgb(c))[0] for c in (style.BG, style.PANEL, style.BAR, style.RIM)]
    assert steps == sorted(set(steps))


async def test_on_256_colours_the_hole_has_its_own(store):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        app.console._color_system = ColorSystem.EIGHT_BIT
        assert any(isinstance(f, DarkGreys) for f in app.get_line_filters())
        hole = app.screen.query_one("#hole", Hole)
        hole.set_motion(False)
        for y in range(hole.size.height):
            for segment in hole.render_line(y):
                assert segment.style.color.number in {*holes.RAMP, *holes.LIP}
        await app.supervisor.disable("alpha")
        await until(pilot, lambda: hole.shut == 1)
        drawn = {s.style.color.number for y in range(16) for s in hole.render_line(y)}
        assert holes._BOARD in drawn and drawn & set(holes.SHUT_LIP)


# -- the docs ---------------------------------------------------------------------------------


class Browser:
    def __init__(self) -> None:
        self.opened: list[str] = []

    def open(self, url: str) -> None:
        self.opened.append(url)


@pytest.mark.parametrize("how", ["D", "click"])
async def test_the_docs_open_from_the_surface(store, monkeypatch, how):
    browser = Browser()
    monkeypatch.setattr(webbrowser, "get", lambda: browser)
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        if how == "D":
            await pilot.press("D")
        else:
            await pilot.click("#left DocsLink")
        await until(pilot, lambda: browser.opened == [DOCS_URL])
        assert any(note.message == DOCS_URL for note in app._notifications)
        assert "open the docs" in [title for title, _, _ in commands(app)]


async def test_first_start_links_the_docs(store):
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        link = app.screen.query_one("#first DocsLink", DocsLink)
        assert link.region.height == 1 and link.region.bottom < 24


def test_a_text_browser_is_not_let_near_the_terminal(monkeypatch):
    opened: list[str] = []
    lynx = webbrowser.GenericBrowser("lynx")
    monkeypatch.setattr(lynx, "open", opened.append)
    monkeypatch.setattr(webbrowser, "get", lambda: lynx)
    _browse(DOCS_URL)
    assert opened == []

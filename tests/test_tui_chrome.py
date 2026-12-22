"""The frame around every screen: the header, the way back up, the hole's board and the docs."""

from __future__ import annotations

import asyncio
import socket
import sys
import time

import pytest
from rich.color import Color, ColorSystem
from textual.widgets import Input, Static, TabbedContent
from textual.widgets._toast import Toast, ToastRack

from prehole import DOCS_URL, style
from prehole.paths import Home
from prehole.profile import LocalAuth, Profile
from prehole.store import Store
from prehole.tui import hole as holes
from prehole.tui.app import PreholeApp, browse
from prehole.tui.base import DepthBar
from prehole.tui.commands import commands
from prehole.tui.dialogs import Confirm
from prehole.tui.dig import Dig
from prehole.tui.hole import Hole
from prehole.tui.settings import Field
from prehole.tui.signin_tab import SignInTab
from prehole.tui.surface import ALL_SHUT, PORT_TAKEN, DocsLink, Surface
from prehole.tui.traffic import ClearLink
from prehole.tui.where import Level, WhereAmI
from prehole.tui.wizard import Wizard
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


async def say_yes(pilot, app: PreholeApp) -> None:
    """Press yes in the question that is coming, once the button is on the screen."""
    await until(
        pilot,
        lambda: (
            isinstance(app.screen, Confirm)
            and any(button.region.size for button in app.screen.query("#yes"))
        ),
    )
    assert await pilot.click("#yes")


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
        await say_yes(pilot, app)
        await until(pilot, lambda: isinstance(app.screen, Surface))
        assert store.load("alpha").url == BACKEND


@pytest.mark.parametrize("opens", ["new_proxy", "action_guide"])
async def test_climbing_leaves_alone_what_is_opened_on_arrival(store, opens):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        await dug(pilot, app, "alpha")
        surface = app.screen_stack[0]
        app.climb_to(surface)
        while app.screen is not surface:
            await asyncio.sleep(0)
        getattr(app, opens)()  # as n or ? pressed at once
        opened = app.screen
        await until(pilot, lambda: not app._climbing)
        await pilot.pause()
        assert app.screen is opened and opened is not surface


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


@pytest.mark.parametrize("how", ["D", "click"])
async def test_the_docs_open_from_the_surface(store, monkeypatch, how):
    opened: list[str] = []
    monkeypatch.setattr("prehole.tui.app.browse", lambda url: opened.append(url) or True)
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        if how == "D":
            await pilot.press("D")
        else:
            await pilot.click("#left DocsLink")
        await until(pilot, lambda: any(DOCS_URL in n.message for n in app._notifications))
        assert opened == [DOCS_URL]
        assert "open the docs" in [title for title, _, _ in commands(app)]


async def test_an_address_that_wraps_is_one_link(store, monkeypatch):
    monkeypatch.setattr("prehole.tui.app.browse", lambda url: False)
    address = f"{DOCS_URL}reference/configuration/#client-variables-only-for-exec"
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24), notifications=True) as pilot:
        app.show_page(address)
        toasts = app.screen.get_child_by_type(ToastRack)
        await until(pilot, lambda: any(t.region.size for t in toasts.walk_children(Toast)))
        await pilot.pause()
        toast = next(iter(toasts.walk_children(Toast)))
        rows = [toast.render_line(y) for y in range(toast.size.height)]
    links = [{s.style.link for s in row if s.style and s.style.link} for row in rows]
    rows_linked = [found for found in links if found]
    assert len(rows_linked) > 1 and all(found == {address} for found in rows_linked)
    shown = "".join(row.text.strip() for row in rows)
    assert address.removeprefix("https://") in shown and "https:" not in shown


async def test_first_start_links_the_docs(store):
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        link = app.screen.query_one("#first DocsLink", DocsLink)
        assert link.region.height == 1 and link.region.bottom < 24


def test_a_text_browser_is_not_let_near_the_terminal(monkeypatch):
    monkeypatch.setenv("BROWSER", "lynx")
    assert browse(DOCS_URL) is False


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in browser is a shell script")
def test_what_the_browser_prints_stays_off_the_screen(tmp_path, monkeypatch, capfd):
    seen = tmp_path / "seen"
    script = tmp_path / "browser"
    script.write_text(f'#!/bin/sh\necho noise; echo worse >&2\necho "$1" > "{seen}"\n')
    script.chmod(0o700)
    monkeypatch.setenv("BROWSER", str(script))
    assert browse(DOCS_URL, wait=30) is True
    assert seen.read_text().strip() == DOCS_URL
    assert capfd.readouterr() == ("", "")


async def test_the_address_is_copied_where_nothing_can_open_it(store, monkeypatch):
    monkeypatch.setattr("prehole.tui.app.browse", lambda url: False)
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        await pilot.press("D")
        await until(pilot, lambda: app.clipboard == DOCS_URL)
        await until(pilot, lambda: any("copied" in n.title for n in app._notifications))


# -- a question that is taken away ------------------------------------------------------------


async def asked(pilot, app: PreholeApp) -> None:
    """Alpha's settings hold something that cannot be saved, and the climb asks about it."""
    (await editing(pilot, app, "backend address")).value = "not an address"
    await click_header(pilot, app, "surface")
    await until(pilot, lambda: isinstance(app.screen, Confirm) and app.screen.query("#yes"))


@pytest.mark.parametrize("how", ["removed elsewhere", "dug elsewhere"])
async def test_climbing_still_works_after_its_question_is_taken_away(store, how):
    add(store, "Alpha")
    add(store, "Beta")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        await asked(pilot, app)
        if how == "removed elsewhere":
            store.delete("alpha")
            await app.supervisor.refresh()
            await until(pilot, lambda: isinstance(app.screen, Surface))
            await dug(pilot, app, "beta")
        else:
            app.dig("beta")
            await until(pilot, lambda: isinstance(app.screen, Dig) and app.screen.slug == "beta")
            await until(pilot, lambda: app.screen.query(DepthBar))
            await pilot.pause()
        await click_header(pilot, app, "surface")
        await until(pilot, lambda: isinstance(app.screen, Surface))


async def test_answering_no_goes_back_to_the_field(store):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        await asked(pilot, app)
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, Dig))
        await until(pilot, lambda: getattr(app.focused, "value", "") == "not an address")


# -- esc and what would be lost ---------------------------------------------------------------


async def test_esc_asks_before_losing_an_invalid_setting(store):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        (await editing(pilot, app, "backend address")).value = "not an address"
        dig = app.screen
        await pilot.press("escape")  # out of the field
        await until(pilot, lambda: app.focused is not None and app.focused.id is None)
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, Confirm) and app.screen.query("#no"))
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is dig)


async def test_esc_asks_before_losing_a_typed_secret(store):
    add(store, "Alpha", headers={"set": {"X-Key": "{secret:key}"}})
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        await dug(pilot, app, "alpha", "signin")
        await until(pilot, lambda: app.screen.query("SignInTab Input"))
        box = app.screen.query_one("SignInTab Input", Input)
        box.focus()
        await pilot.press(*"sekret")
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.focused, SignInTab))
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, Confirm) and app.screen.query("#yes"))
        assert "sekret" not in str(app.screen.detail)
        await say_yes(pilot, app)
        await until(pilot, lambda: isinstance(app.screen, Surface))


async def test_the_wizard_asks_only_when_something_was_filled_in(store):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        app.new_proxy()
        await until(pilot, lambda: isinstance(app.screen, Wizard) and app.focused is not None)
        await click_header(pilot, app, "surface")
        await until(pilot, lambda: isinstance(app.screen, Surface))
        app.new_proxy()
        await until(pilot, lambda: isinstance(app.screen, Wizard) and app.focused is not None)
        await pilot.press(*"http://127.0.0.1:9")
        await click_header(pilot, app, "surface")
        await say_yes(pilot, app)
        await until(pilot, lambda: isinstance(app.screen, Surface))


# -- clearing, and a port that is taken -------------------------------------------------------


@pytest.mark.parametrize("size", [(120, 36), (80, 24)])
async def test_the_traffic_tab_has_clear_to_click(store, size):
    add(store, "Alpha")
    app = PreholeApp(store)
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        await dug(pilot, app, "alpha")
        assert app.screen.query_one(TabbedContent).active == "traffic"
        link = app.screen.query_one(ClearLink)
        assert link.region.height == 1 and link.region.right <= size[0]
        await pilot.click(ClearLink)
        await until(pilot, lambda: any(n.message == "nothing to clear" for n in app._notifications))


async def test_a_taken_port_is_not_said_to_open_with_space(store):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        listen = {"port": taken.getsockname()[1]}
        add(store, "Alpha", listen=listen)
        app = PreholeApp(store)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            tip = app.screen.query_one("#tip", Static)
            await until(pilot, lambda: str(tip.render()) == PORT_TAKEN.plain)
            await until(pilot, lambda: app.focused is not None)
            keys = app.screen.keys_now()
            assert ("e", "change port") in keys and "space" not in dict(keys)

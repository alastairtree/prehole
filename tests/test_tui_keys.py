"""Getting about a proxy with the keyboard, and what has the focus when a screen opens."""

from __future__ import annotations

import json
import time

import pytest
from textual.color import Color
from textual.widgets import Button, Input, Select, TabbedContent
from textual.widgets._select import SelectOverlay

from prehole import style
from prehole.engine.events import Event, EventKind, Exchange
from prehole.engine.server import ProxyState
from prehole.paths import Home
from prehole.profile import Headers, LocalAuth, OAuth, Policy, Profile
from prehole.recipes import RECIPES
from prehole.shell import Shell
from prehole.store import Store
from prehole.tui import prefs
from prehole.tui.app import PreholeApp
from prehole.tui.base import KeyBar
from prehole.tui.card import BrokenCard, ProxyCard
from prehole.tui.connect import ConnectTab, Segments, Snippet
from prehole.tui.dialogs import Confirm
from prehole.tui.dig import TABS, Dig
from prehole.tui.request import Bytes, Request
from prehole.tui.rules import RulesTab
from prehole.tui.settings import Field, SettingsTab
from prehole.tui.signin_tab import SignInTab
from prehole.tui.surface import Surface
from prehole.tui.toggle import Toggle
from prehole.tui.traffic import TrafficList


@pytest.fixture
def store(tmp_path, monkeypatch) -> Store:
    monkeypatch.setenv("PREHOLE_MOTION", "0")
    return Store(Home(tmp_path / "home").ensure())


def add(store: Store, name: str = "Alpha", **fields) -> str:
    fields.setdefault("local_auth", LocalAuth(mode="none"))
    fields.setdefault("url", "http://127.0.0.1:9")
    return store.create(Profile(name=name, **fields), assign_port=False)


async def until(pilot, condition, timeout: float = 8) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        await pilot.pause(0.02)


async def dug(app: PreholeApp, pilot, slug: str, tab: str = "traffic") -> Dig:
    await until(pilot, lambda: slug in app.supervisor.proxies)
    app.dig(slug, tab)
    await until(pilot, lambda: isinstance(app.screen, Dig) and app.screen.focused is not None)
    return app.screen


def tab_of(app: PreholeApp) -> str:
    return app.screen.query_one(TabbedContent).active


def fall_in(app: PreholeApp, slug: str, count: int = 3) -> None:
    proxy = app.supervisor.proxies[slug]
    for _ in range(count):
        exchange = Exchange(profile=slug, method="GET", target="/x", status=200, duration_ms=3)
        proxy._publish(Event(EventKind.STARTED, slug, exchange=exchange))
        proxy._publish(Event(EventKind.FINISHED, slug, exchange=exchange))


# -- what has the focus ------------------------------------------------------------------------


async def test_each_tab_opens_with_the_focus_somewhere_that_shows(store):
    slug = add(store, headers=Headers(set={"X": "{secret:k}"}))
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug)
        # nothing in the list, so it is the tab that is lit
        assert isinstance(screen.focused, TrafficList) and screen.has_class("at-tabs")
        fall_in(app, slug)
        await until(pilot, lambda: not screen.has_class("at-tabs"))  # now a row is
        for key, kind, lit in (
            ("2", Snippet, False),
            ("3", SignInTab, True),
            ("4", RulesTab, True),
            ("5", SettingsTab, True),
        ):
            await pilot.press(key)
            await until(pilot, lambda kind=kind: isinstance(screen.focused, kind))
            assert screen.has_class("at-tabs") is lit


async def test_a_field_that_is_in_use_keeps_the_focus(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "settings")
        box = screen.query_one("SettingsTab Input", Input)
        box.focus()
        screen.on_tabbed_content_tab_activated()  # which can come late
        await pilot.pause()
        assert screen.focused is box


async def test_one_label_is_lit_the_one_of_the_field_in_use(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "settings")
        for _ in range(3):
            await pilot.press("down")
            field = next(n for n in screen.focused.ancestors if isinstance(n, Field))
            assert [f for f in screen.query(Field) if f.has_class("-at")] == [field]


async def test_the_lit_tab_and_label_look_it(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "settings")

        def tab() -> str:
            return screen.query_one("Tab.-active").styles.color.hex

        lit = Color.parse(app.get_css_variables()["accent"]).hex
        name, address = list(screen.query(Field))[:2]
        await until(pilot, lambda: tab() == lit)
        await pilot.press("down")
        await until(pilot, lambda: tab() != lit)
        labels = [field.query_one(".label").styles.color.hex for field in (name, address)]
        assert labels[0] == style.AMBER.upper() != labels[1]


# -- arrows ------------------------------------------------------------------------------------


async def test_left_and_right_go_through_the_tabs(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await dug(app, pilot, slug)
        seen = [tab_of(app)]
        for _ in range(5):
            await pilot.press("right")
            seen.append(tab_of(app))
        assert seen == [*TABS, "settings"]
        await pilot.press("left")
        assert tab_of(app) == "rules"


@pytest.mark.parametrize("tab", ["connect", "signin", "rules", "settings"])
@pytest.mark.parametrize("size", [(120, 36), (80, 24)])
async def test_down_visits_everything_and_up_comes_back_to_the_tabs(store, tab, size):
    slug = add(store, headers=Headers(set={"X": "{secret:a}", "Y": "{secret:b}"}))
    app = PreholeApp(store)
    async with app.run_test(size=size) as pilot:
        screen = await dug(app, pilot, slug, tab)
        visited = [screen.focused]

        def place() -> tuple:  # a box with two lines is left from its last one
            return screen.focused, getattr(screen.focused, "cursor_location", None)

        while True:
            was = place()
            await pilot.press("down")
            if place() == was:
                break
            visited.append(screen.focused)
            region, page = screen.focused.region, screen.query_one(TabbedContent).region
            assert region.height and page.contains_region(region), "out of sight"
        pane = screen._pane()
        # one stop on every line: what is beside it is for left and right
        chain = [w for w in screen.focus_chain if pane in w.ancestors]
        beside = [w for w in chain if w.id in ("allow", "read_only_allow", "shell", "again")]
        assert {id(w) for w in chain if w not in beside} <= {id(w) for w in visited}
        for _ in range(len(visited) + 2):  # connect starts below its choosers
            await pilot.press("up")
        assert screen.focused is pane and screen.has_class("at-tabs")


async def test_arrows_leave_a_link_or_a_button_but_not_a_switch(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "connect")
        screen.query_one("#to-settings").focus()
        await pilot.press("right")
        assert tab_of(app) == "signin"
        await pilot.press("5")
        await until(pilot, lambda: isinstance(screen.focused, SettingsTab))
        screen.query_one("#delete-proxy").focus()
        await pilot.press("left")
        assert tab_of(app) == "rules"
        await until(pilot, lambda: isinstance(screen.focused, RulesTab))
        await pilot.press("down", "left", "right")
        assert tab_of(app) == "rules" and isinstance(screen.focused, Toggle)


async def test_the_rule_lists_are_side_by_side(store):
    slug = add(store, policy=Policy(deny=["/a", "/b"]))
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "rules")
        await pilot.press("down")
        assert isinstance(screen.focused, Toggle)
        await pilot.press("down")
        assert screen.focused.id == "deny"
        await pilot.press("down")  # its second line
        assert screen.focused.id == "deny" and screen.focused.cursor_location[0] == 1
        await pilot.press("right", "right", "right")  # over the end of "/b"
        assert screen.focused.id == "allow"
        await pilot.press("left")
        assert screen.focused.id == "deny"
        await pilot.press("down")
        assert screen.focused.id == "try"


# -- the connect tab's choosers ----------------------------------------------------------------


async def test_the_choosers_answer_to_arrows(store, monkeypatch):
    monkeypatch.setenv("SHELL", "/bin/bash")
    monkeypatch.delenv("WSL_DISTRO_NAME", raising=False)
    github = RECIPES["github"].build("http://127.0.0.1:9")
    github.name = "GitHub"
    slug = store.create(github, assign_port=False)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        screen = await dug(app, pilot, slug, "connect")
        view, shell = screen.query_one("#view", Segments), screen.query_one("#shell", Segments)
        assert shell.region.right >= 76 and shell.region.y == view.region.y  # to the right
        start = shell.value
        await pilot.press("up")
        assert screen.focused is view and view.value == "tool"
        await pilot.press("right")
        assert view.value == "curl"
        await pilot.press("right")
        assert screen.focused is shell and shell.value == start
        values = list(shell.options)
        for _ in values:
            await pilot.press("right")
        assert shell.value == values[-1] and screen.focused is shell  # it stops there
        for _ in values[1:]:
            await pilot.press("left")
        assert shell.value == values[0]
        await pilot.press("left")
        assert screen.focused is view


@pytest.mark.parametrize(
    ("system", "login", "first", "last", "shown"),
    [
        ("nt", "", "powershell", "dotenv", "powershell"),
        ("posix", "/bin/bash", "bash", "powershell", "bash"),
        ("posix", "/bin/zsh", "bash", "powershell", "bash"),
        ("posix", "", "bash", "powershell", "bash"),
        ("posix", "/usr/bin/pwsh", "bash", "powershell", "powershell"),
    ],
)
async def test_the_likely_shell_is_shown_and_comes_first(
    store, monkeypatch, system, login, first, last, shown
):
    monkeypatch.setattr(ConnectTab, "system", system)
    monkeypatch.setenv("SHELL", login)
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        screen = await dug(app, pilot, slug, "connect")
        shell = screen.query_one("#shell", Segments)
        options = list(shell.options)
        assert (options[0], options[-1], shell.value) == (first, last, shown)


def test_a_look_at_powershell_away_from_windows_is_not_kept(tmp_path, monkeypatch):
    monkeypatch.setenv("SHELL", "/bin/bash")
    home = Home(tmp_path / "one").ensure()
    prefs.keep_shell(home, Shell.dotenv, "posix")  # on the way there
    prefs.keep_shell(home, Shell.powershell, "posix")
    assert prefs.shell_of(home, "posix") is Shell.powershell  # for this run
    assert "shell" not in (home.root / "ui.json").read_text(encoding="utf-8")
    # one an earlier version wrote down
    other = Home(tmp_path / "two").ensure()
    (other.root / "ui.json").write_text('{"shell": "powershell"}', encoding="utf-8")
    assert prefs.shell_of(other, "posix") is Shell.bash
    assert prefs.shell_of(other, "nt") is Shell.powershell
    # what an earlier run chose survives the look, and what `o` goes by on the way to it
    (other.root / "ui.json").write_text('{"shell": "fish", "more": 1}', encoding="utf-8")
    prefs.keep_shell(other, Shell.dotenv, "posix")
    prefs.keep_shell(other, Shell.powershell, "posix")
    assert json.loads((other.root / "ui.json").read_text(encoding="utf-8")) == {
        "shell": "fish",
        "more": 1,
    }
    # anything else is kept, and takes over from the look
    prefs.keep_shell(home, Shell.fish, "posix")
    assert prefs.shell_of(home, "posix") is Shell.fish
    assert "fish" in (home.root / "ui.json").read_text(encoding="utf-8")


async def test_enter_copies_the_box_it_is_on(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "connect")
        for name in ("vars", "set", "run", "exec"):
            assert screen.focused.id == name
            await pilot.press("enter")
            assert app.clipboard == screen.query_one(f"#{name}", Snippet).copies != ""
            await pilot.press("down")


# -- open and shut, everywhere -----------------------------------------------------------------


@pytest.mark.parametrize("key", ["1", "2", "3", "4", "5"])
async def test_space_opens_and_shuts_on_every_tab(store, key):
    slug = add(store)
    app = PreholeApp(store)

    def is_open() -> bool:
        return app.supervisor.proxies[slug].state is ProxyState.RUNNING

    async with app.run_test(size=(80, 24)) as pilot:
        screen = await dug(app, pilot, slug)
        await pilot.press(key)
        keys = screen.query_one(KeyBar)
        assert ("space", "shut") in keys.keys
        await pilot.press("space")
        await until(pilot, lambda: not is_open() and ("space", "open") in keys.keys)
        assert not store.load(slug).enabled
        await pilot.press("space")
        await until(pilot, lambda: is_open() and ("space", "shut") in keys.keys)


async def test_space_opens_and_shuts_deeper_down_too(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug)
        fall_in(app, slug)
        await until(pilot, lambda: bool(screen.query_one(TrafficList).shown))
        for press, kind in (("enter", Request), ("b", Bytes)):
            await pilot.press(press)
            await until(pilot, lambda kind=kind: isinstance(app.screen, kind))
            was = store.load(slug).enabled
            await pilot.press("space")
            await until(pilot, lambda was=was: store.load(slug).enabled is not was)


async def test_space_is_the_switchs_or_the_fields_own_there(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "rules")
        await pilot.press("down", "space")
        await until(pilot, lambda: store.load(slug).policy.read_only)
        await pilot.press("t", "a", "space", "b")
        assert screen.query_one("#try", Input).value == "a b"
        assert store.load(slug).enabled
        assert not any(key == "space" for key, _ in screen.query_one(KeyBar).keys)


# -- deleting ----------------------------------------------------------------------------------


@pytest.mark.parametrize("way", ["delete", "backspace", "button", "card"])
async def test_a_proxy_is_deleted_by_name(store, way):
    slug = add(store, "GitHub", oauth=OAuth(issuer="http://127.0.0.1:9/x"))
    add(store, "Other")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        if way == "card":
            await until(pilot, lambda: isinstance(app.focused, ProxyCard))
            app.screen.focus_proxy(slug)
            await until(pilot, lambda: getattr(app.focused, "slug", "") == slug)
            assert ("delete", "delete") in app.screen.query_one(KeyBar).keys
            await pilot.press("backspace")
        elif way == "button":
            screen = await dug(app, pilot, slug, "settings")
            button = screen.query_one("#delete-proxy", Button)
            assert str(button.label) == "delete GitHub proxy"
            button.focus()
            await pilot.press("enter")
        else:
            await dug(app, pilot, slug)
            await pilot.press(way)
        await until(pilot, lambda: isinstance(app.screen, Confirm) and app.screen.query("#no"))
        assert app.screen.heading == "fill in GitHub's hole?"
        assert str(app.screen.query_one("#yes", Button).label) == "delete GitHub proxy"
        assert app.focused.id == "no"
        await pilot.press("right", "enter")
        await until(pilot, lambda: isinstance(app.screen, Surface))
        assert store.slugs() == ["other"]
        said = [n.message for n in app._notifications if "delete" in n.message]
        assert said == ["the GitHub proxy is deleted"]  # and not that someone else did it


async def test_an_open_list_takes_the_keys(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "settings")
        screen.query(Select).first().focus()
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(screen.focused, SelectOverlay))
        assert not any(key == "space" for key, _ in screen.query_one(KeyBar).keys)
        await pilot.press("space", "backspace", "delete", "left")
        assert app.screen is screen and tab_of(app) == "settings"
        assert store.load(slug).enabled


async def test_a_broken_profile_is_removed_with_either_key(store):
    for name in ("one", "two"):
        (store.home.profiles / f"{name}.toml").write_text("no = [", encoding="utf-8")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, BrokenCard))
        for key in ("backspace", "delete"):
            await pilot.press(key)
            await until(pilot, lambda: isinstance(app.screen, Confirm))
            await pilot.press("escape")
            await until(pilot, lambda: isinstance(app.focused, BrokenCard))


async def test_backspace_in_a_field_only_takes_a_letter(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "settings")
        await pilot.press("down", "end", "backspace")
        assert screen.focused.value == "Alph" and app.screen is screen

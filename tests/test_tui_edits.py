"""Edits made in the app and elsewhere at once, and screens that come and go early."""

from __future__ import annotations

import time

import pytest
from textual.widgets import Input, Static, TextArea

from prehole.engine.events import Exchange
from prehole.paths import Home
from prehole.profile import Headers, LocalAuth, Policy, Profile
from prehole.store import Store
from prehole.tui.app import PreholeApp
from prehole.tui.dialogs import Confirm
from prehole.tui.dig import Dig
from prehole.tui.rules import RulesTab
from prehole.tui.settings import Field, SettingsTab
from prehole.tui.signin_tab import SignInTab
from prehole.tui.surface import Surface
from prehole.tui.traffic import CAP, TrafficList, TrafficTab

NOWHERE = "http://127.0.0.1:9"


@pytest.fixture
def store(tmp_path):
    return Store(Home(tmp_path / "home"))


def add(store: Store, **fields) -> str:
    profile = Profile(name="Echo", url=NOWHERE, local_auth=LocalAuth(mode="none"), **fields)
    return store.create(profile, assign_port=False)


async def until(pilot, condition, timeout: float = 8) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        await pilot.pause(0.05)


async def dug(app: PreholeApp, pilot, slug: str, tab: str) -> None:
    await until(pilot, lambda: slug in app.supervisor.proxies)
    app.dig(slug, tab)
    await until(pilot, lambda: isinstance(app.screen, Dig) and app.screen.focused is not None)


async def elsewhere(app: PreholeApp, pilot, slug: str, change) -> None:
    """Change the profile as the command line would, and wait for the app to see it."""
    profile = app.store.load(slug)
    change(profile)
    app.store.save(slug, profile)
    await app.supervisor.refresh()
    await pilot.pause(0.2)


def field(app: PreholeApp, path: str) -> Field:
    return next(f for f in app.screen.query(Field) if f.setting.path == path)


async def test_leaving_an_unedited_field_keeps_a_change_made_elsewhere(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "settings")
        box = field(app, "notes").query_one(Input)
        box.focus()
        await elsewhere(app, pilot, slug, lambda p: setattr(p, "notes", "from the cli"))
        await until(pilot, lambda: box.value == "from the cli")  # focused, not edited
        await pilot.press("tab")
        await pilot.pause(0.2)
        assert store.load(slug).notes == "from the cli"


async def test_a_box_being_typed_in_survives_a_change_elsewhere(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "rules")
        box = app.screen.query_one("#deny", TextArea)
        box.focus()
        await pilot.press(*"/typed")
        await elsewhere(app, pilot, slug, lambda p: p.policy.deny.append("DELETE /**"))
        assert box.text == "/typed"
        await until(pilot, lambda: "changed elsewhere" in str(box.border_subtitle))
        await pilot.press("tab")
        await pilot.pause(0.2)
        assert store.load(slug).policy.deny == ["DELETE /**"] and box.text == "/typed"
        tab = app.screen.query_one(RulesTab)
        assert "changed elsewhere" in str(await tab.save_pending())
        box.focus()
        await pilot.press("ctrl+s")
        await until(pilot, lambda: store.load(slug).policy.deny == ["/typed"])


async def test_read_only_does_not_write_the_lists(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "rules")
        profile = store.load(slug)
        profile.policy.allow = ["/keep/**"]
        store.save(slug, profile)  # the app has not noticed yet
        await pilot.press("space")
        await until(pilot, lambda: store.load(slug).policy.read_only)
        assert store.load(slug).policy == Policy(read_only=True, allow=["/keep/**"])


async def test_quitting_says_what_is_not_saved(store):
    slug = add(store, headers=Headers(set={"X-Key": "{secret:k}"}))
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "settings")
        settings = app.screen.query_one(SettingsTab)
        port = field(app, "listen.port").query_one(Input)
        port.value = "many"
        assert "port" in str(await settings.save_pending())
        port.value = "0"
        assert await settings.save_pending() is None
        await pilot.press("3")
        signin = app.screen.query_one(SignInTab)
        assert signin.save_pending() is None
        signin.query_one(Input).value = "abc"
        assert signin.save_pending() == "a new value for k is not saved yet."
        await app.action_quit()
        await until(pilot, lambda: isinstance(app.screen, Confirm))


async def test_an_error_outlives_the_word_that_the_last_value_was_saved(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "settings")
        settings = app.screen.query_one(SettingsTab)
        days = field(app, "logging.keep_days")
        days.query_one(Input).value = "5"
        assert await settings.apply(days)
        days.query_one(Input).value = "many"
        assert not await settings.apply(days)
        await pilot.pause(2.7)  # "saved" goes after 2.5
        assert "not saved" in str(days.query_one(".help", Static).render())


@pytest.mark.parametrize("frames", [0, 0.01, 0.05])
async def test_a_dig_popped_before_it_is_built(store, frames):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: slug in app.supervisor.proxies)
        for tab in ("traffic", "rules", "signin"):
            app.dig(slug, tab)
            if frames:
                await pilot.pause(frames)
            app.pop_screen()
        await pilot.pause(0.3)
        assert not isinstance(app.screen, Dig)


@pytest.mark.parametrize(
    ("tab", "key"), [("connect", "g"), ("signin", "submit"), ("settings", None)]
)
async def test_a_proxy_removed_elsewhere_drops_you_at_the_surface(store, tab, key):
    slug = add(store, headers=Headers(set={"X-Key": "{secret:k}"}))
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, tab)
        if key == "g":
            await pilot.press("g")
            await until(pilot, lambda: isinstance(app.screen, Confirm))
        store.delete(slug)
        await app.supervisor.refresh()
        await until(pilot, lambda: isinstance(app.screen, Surface))
        assert not store.home.secrets_file(slug).exists()


async def test_a_removed_proxy_gets_no_secrets_file_back(store):
    slug = add(store, headers=Headers(set={"X-Key": "{secret:k}"}))
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "signin")
        box = app.screen.query_one(SignInTab).query_one(Input)
        box.focus()
        store.delete(slug)  # before the app has noticed
        box.value = "abc"
        await pilot.press("enter")
        await pilot.pause(0.2)
        assert not store.home.secrets_file(slug).exists()


async def test_a_corrupt_secrets_file_is_said_not_crashed_on(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36), notifications=True) as pilot:
        await dug(app, pilot, slug, "connect")
        store.home.secrets_file(slug).write_text("{oops")
        await pilot.press("g")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        await pilot.press("tab", "enter")
        await until(pilot, lambda: any("JSON" in n.message for n in app._notifications))


async def test_secret_boxes_follow_the_headers_and_keep_what_is_typed(store):
    slug = add(store, headers=Headers(set={"X-B": "{secret:b}"}))
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "signin")
        tab = app.screen.query_one(SignInTab)
        first = tab.query_one(Input)
        first.value = "typed"
        both = {"X-A": "{secret:a}", "X-B": "{secret:b}"}
        await elsewhere(app, pilot, slug, lambda p: setattr(p.headers, "set", both))
        await until(pilot, lambda: [b.name for b in tab.query(Input)] == ["a", "b"])
        assert first.value == "typed"
        await elsewhere(app, pilot, slug, lambda p: setattr(p.headers, "set", {}))
        await until(pilot, lambda: not tab.query(Input))


def exchange(status: int | None = None) -> Exchange:
    return Exchange("p", "GET", "/api/x", status=status)


async def test_the_live_table_is_redrawn_a_few_times_a_second_at_most(store, monkeypatch):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "traffic")
        tab = app.screen.query_one(TrafficTab)
        batches: list[int] = []
        monkeypatch.setattr(tab.table, "add", lambda batch: batches.append(len(batch)))
        for _ in range(50):
            tab.arrived([exchange(200)])
        assert len(batches) <= 1
        await until(pilot, lambda: sum(batches) == 50)
        assert len(batches) <= 2


async def test_rows_are_drawn_once_until_what_they_show_changes(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "traffic")
        table = app.screen.query_one(TrafficList)
        pending = exchange()
        table.add([pending])
        await pilot.pause()
        first = table.render_line(0)
        assert table.render_line(0) is first
        pending.status = 503
        table.add([pending])
        assert "503" in table.render_line(0).text


async def test_adding_to_a_filtered_full_table_matches_building_it_anew(store):
    slug = add(store)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "traffic")
        table = app.screen.query_one(TrafficList)
        table.filter(["5xx"])
        items = [exchange(500 if n % 3 == 0 else 200) for n in range(CAP + 30)]
        late = items[CAP - 1]
        for start in range(0, len(items), 70):
            table.add(items[start : start + 70])
        late.status = 502  # an answer that brings a known row into the filter
        table.add([late])
        assert table.items == items[-CAP:]
        assert table.shown == [i for i in items[-CAP:] if i.status and i.status >= 500]


async def test_an_older_profile_is_offered_what_its_recipe_lets_by_now(store):
    from prehole.recipes import RECIPES

    profile = RECIPES["github"].build(NOWHERE)
    profile.name, profile.policy.read_only, profile.policy.read_only_allow = "Hub", True, []
    slug = store.create(profile)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "rules")
        await until(pilot, lambda: app.screen.query_one("#missing").display)
        assert store.load(slug).policy.read_only_allow == []  # never by itself
        await pilot.press("plus")
        await until(pilot, lambda: store.load(slug).policy.read_only_allow == ["GRAPHQL /graphql"])
        await until(pilot, lambda: not app.screen.query_one("#missing").display)
        assert app.screen.query_one("#read_only_allow", TextArea).text == "GRAPHQL /graphql"


async def test_a_long_value_is_not_hidden_by_a_scroll_bar(store):
    slug = store.create(Profile(name="Far", url="https://platform.example.org/" + "x" * 90))
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "settings")
        await until(pilot, lambda: len(app.screen.query(Input)) > 5)
        fields = [f for f in app.screen.query(Input) if f.value.startswith("https://platform")]
        assert fields and fields[0].styles.scrollbar_size_horizontal == 0
        y = fields[0].region.y
        assert "platform.example.org" in "".join(
            s.text for s in app.screen._compositor.render_strips()[y]
        )

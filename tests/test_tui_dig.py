"""Digging into one proxy: the real app, a real supervisor, a real backend."""

from __future__ import annotations

import asyncio
import os
import time
from typing import cast

import aiohttp
import pytest
from aiohttp import web
from fake_idp import FakeIdP
from textual.widgets import Input, Static, Tab, TabbedContent, TextArea

from prehole import DOCS_URL
from prehole.auth.login import login
from prehole.engine.events import Exchange
from prehole.logs import reader
from prehole.paths import Home
from prehole.profile import Headers, LocalAuth, OAuth, Policy, Profile
from prehole.recipes import RECIPES, needed_sign_in
from prehole.shell import Shell
from prehole.store import Store
from prehole.tui.app import PreholeApp
from prehole.tui.base import KeyBar
from prehole.tui.card import ProxyCard
from prehole.tui.connect import HIDDEN, ConnectTab, Segments, Snippet
from prehole.tui.dialogs import Confirm
from prehole.tui.dig import Dig
from prehole.tui.prefs import keep_shell, shell_of
from prehole.tui.request import Request
from prehole.tui.settings import Field, SettingsTab
from prehole.tui.signin_tab import SignInTab
from prehole.tui.toggle import Toggle
from prehole.tui.traffic import CAP, Days, TrafficList, TrafficTab, clean, matches, row


@pytest.fixture
async def backend():
    async def answer(request: web.Request) -> web.Response:
        status = 500 if "boom" in request.path else 200
        return web.json_response({"ok": True}, status=status)

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", answer)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    yield f"http://127.0.0.1:{runner.addresses[0][1]}"
    await runner.cleanup()


@pytest.fixture
def store(tmp_path):
    return Store(Home(tmp_path / "home"))


def add(store: Store, url: str, **fields) -> str:
    fields.setdefault("local_auth", LocalAuth(mode="none"))
    return store.create(Profile(name="Echo", url=url, **fields), assign_port=False)


async def until(pilot, condition, timeout: float = 8) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        await pilot.pause(0.05)


async def dug(app: PreholeApp, pilot, slug: str, tab: str = "traffic") -> Dig:
    await until(pilot, lambda: slug in app.supervisor.proxies)
    app.dig(slug, tab)
    await until(pilot, lambda: isinstance(app.screen, Dig) and app.screen.focused is not None)
    return cast("Dig", app.screen)


async def call(app: PreholeApp, slug: str, *requests: tuple[str, str]) -> None:
    proxy = app.supervisor.proxies[slug]
    async with aiohttp.ClientSession() as session:
        for method, path in requests:
            async with session.request(method, proxy.url + path) as response:
                await response.read()


def shown(app: PreholeApp) -> list[str]:
    table = app.screen.query_one(TrafficList)
    return [f"{e.method} {e.target}" for e in table.shown]


def text_of(app: PreholeApp, selector: str) -> str:
    return str(app.screen.query_one(selector, Static).render())


async def test_traffic_arrives_filters_and_opens(store, backend):
    slug = add(store, backend, policy=Policy(deny=["DELETE /api/**"]))
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: slug in app.supervisor.proxies)
        await call(app, slug, ("GET", "/api/before"))
        await dug(app, pilot, slug)
        await call(app, slug, ("POST", "/api/flows"), ("DELETE", "/api/x"), ("GET", "/boom"))
        await until(pilot, lambda: len(shown(app)) == 4)
        table = app.screen.query_one(TrafficList)
        lines = [row(e, _columns()).plain for e in table.shown]
        assert "⊘ DELETE /api/**" in lines[2] and "500" in lines[3]

        await pilot.press("slash", *"post")
        assert shown(app) == ["POST /api/flows"]
        await pilot.press("escape")
        assert len(shown(app)) == 4

        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Request))
        assert cast("Request", app.screen).crumb.startswith("#")
        await pilot.press("escape", "escape")
        await until(pilot, lambda: not isinstance(app.screen, Dig))


def _columns():
    from prehole.tui.traffic import Columns

    return Columns(120)


def test_filter_words():
    slow = Exchange("p", "GET", "/api/flow_runs/1?refused", status=200, duration_ms=1500)
    ws = Exchange("p", "WS", "/events", status=101, duration_ms=5000)
    assert matches(slow, ["get", "2xx", "slow", "flow_runs"])
    assert matches(slow, ["200"]) and not matches(slow, ["refused"])
    assert matches(ws, ["ws"]) and not matches(ws, ["slow"])
    assert not matches(slow, ["post"]) and not matches(slow, ["error"])


def test_untrusted_text_cannot_drive_the_terminal():
    assert clean("a\x1b[2J\x07‮b") == "a·[2J··b"
    line = row(Exchange("p", "G\x1b", "/\x1b]0;x\x07[bold]"), _columns()).plain
    assert line.isprintable() and "[bold]" in line


async def test_a_flood_is_capped_and_the_cursor_stays(store, backend):
    slug = add(store, backend)
    app = PreholeApp(store)
    async with app.run_test(size=(100, 30)) as pilot:
        await dug(app, pilot, slug)
        tab = app.screen.query_one(TrafficTab)
        table = tab.table
        tab.arrived([Exchange(slug, "GET", f"/{n}", duration_ms=1) for n in range(CAP)])
        assert table.follow and table.cursor == CAP - 1
        await pilot.press("up", "up", "up")
        here = table.current
        assert not table.follow
        started = time.monotonic()
        for tick in range(30):  # two seconds of 300 requests a second
            batch = [Exchange(slug, "GET", f"/{tick}/{n}", duration_ms=1) for n in range(20)]
            tab.arrived(batch)
        assert time.monotonic() - started < 1.5
        assert len(table.shown) == CAP and table.current is here
        await pilot.press("f")
        assert table.follow and table.cursor == CAP - 1


async def test_history_is_read_from_the_log(store, backend):
    slug = add(store, backend, logging={"bodies": True})
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug)
        await call(app, slug, ("GET", "/api/logged"))

        await until(pilot, lambda: reader.har_entries(store.home, slug))
        await pilot.press("h")
        await until(pilot, lambda: isinstance(app.screen, Days))
        await pilot.press("down", "enter")
        await until(pilot, lambda: isinstance(app.screen, Dig))
        tab = app.screen.query_one(TrafficTab)
        await until(pilot, lambda: tab.day is not None and tab.table.shown)
        assert shown(app) == ["GET /api/logged"]
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Request))
        shot = cast("Request", app.screen).shot
        assert shot.captured and b"ok" in shot.response.body
        await pilot.press("escape", "escape")
        await until(pilot, lambda: tab.day is None)


async def test_tabs_and_connect(store, backend):
    slug = add(store, backend, local_auth=LocalAuth(mode="basic"))
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        screen = await dug(app, pilot, slug)
        await pilot.press("2")
        await until(pilot, lambda: screen.focused is box(app, "vars"))
        password = app.supervisor.proxies[slug].secrets.local_password
        assert HIDDEN in text_of(app, "#vars") and password not in text_of(app, "#vars")
        await pilot.press("v")
        assert password in text_of(app, "#vars").replace("\n", "")
        await pilot.press("c")
        assert password in app.clipboard
        await pilot.press("g", "tab", "enter")
        await until(pilot, lambda: app.supervisor.proxies[slug].secrets.local_password != password)
        assert screen.query_one(KeyBar).keys[0] == ("enter", "copy")
        # one view only, so no key to switch it
        assert ("t", "view") not in screen.query_one(KeyBar).keys


async def test_rules_save_and_try(store, backend):
    slug = add(store, backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "rules")
        screen.query_one("#try", Input).value = "DELETE /api/x"
        await pilot.pause()
        assert "goes through" in text_of(app, "#verdict")
        screen.query_one("#deny", TextArea).text = "DELETE /api/**"
        await pilot.pause()
        assert "refused" in text_of(app, "#verdict")
        await pilot.press("ctrl+s")
        await until(pilot, lambda: store.load(slug).policy.deny == ["DELETE /api/**"])

        screen.query_one("#allow", TextArea).text = "NOPE nonsense"
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert screen.query_one("#allow").has_class("-bad")
        assert store.load(slug).policy.allow == []

        screen.query_one(Toggle).focus()
        await pilot.press("space")
        await until(pilot, lambda: app.supervisor.proxies[slug].profile.policy.read_only)


async def test_settings_apply_and_explain(store, backend):
    slug = add(store, backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "settings")
        tab = screen.query_one(SettingsTab)
        fields = {f.setting.path: f for f in tab.query(Field)}
        assert "oauth.issuer" not in fields

        fields["name"].query_one(Input).focus()
        fields["name"].query_one(Input).value = "Renamed"
        await pilot.press("enter")
        await until(pilot, lambda: app.supervisor.proxies[slug].profile.name == "Renamed")

        port = fields["listen.port"]
        port.query_one(Input).focus()
        port.query_one(Input).value = "99999"
        await pilot.press("enter")
        await pilot.pause()
        assert "not saved" in str(port.query_one(".help", Static).render())
        assert store.load(slug).listen.port == 0

        fields["backend.mask_credentials"].query_one(Toggle).focus()
        await pilot.press("space")
        await until(pilot, lambda: not store.load(slug).backend.mask_credentials)
        await pilot.press("escape")
        assert screen.focused is tab


async def test_a_secret_is_given_under_credentials(store, backend):
    headers = Headers(set={"Authorization": "Bearer {secret:token}"})
    slug = add(store, backend, headers=headers)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "signin")
        assert "missing" in text_of(app, "#card")
        box = screen.query_one(SignInTab).query_one(Input)
        box.focus()
        box.value = "hunter2-hunter2"
        await pilot.press("enter")
        await until(pilot, lambda: store.secrets(slug).values.get("token") == "hunter2-hunter2")
        await pilot.pause()
        assert "hunter2" not in app.export_screenshot() and box.value == ""


async def test_sign_in_tab_shows_refreshes_and_signs_out(store):
    async with FakeIdP() as idp:
        slug = add(store, "http://127.0.0.1:1", oauth=OAuth(issuer=idp.issuer, redirect_port=0))
        urls: asyncio.Queue[str] = asyncio.Queue()
        task = asyncio.create_task(
            login(slug, store, open_browser=lambda url: False, on_url=urls.put_nowait)
        )
        async with aiohttp.ClientSession() as session, session.get(await urls.get()) as response:
            await response.read()
        await task
        app = PreholeApp(store)
        async with app.run_test(size=(120, 36)) as pilot:
            screen = await dug(app, pilot, slug, "signin")
            await until(pilot, lambda: "signed in as alice" in text_of(app, "#card"))
            assert "━" in text_of(app, "#card")
            token = store.secrets(slug).token
            assert token is not None and token.access_token not in app.export_screenshot()
            await pilot.press("u")
            await until(
                pilot,
                lambda: store.secrets(slug).token.access_token != token.access_token,  # type: ignore[union-attr]
            )
            await pilot.press("o", "tab", "enter")
            await until(pilot, lambda: store.secrets(slug).token is None)
            await until(pilot, lambda: "sign-in needed" in text_of(app, "#card"))
            assert screen.query_one(TabbedContent).active == "signin"


async def test_clearing_the_logs_asks_then_empties_everything(store, backend):
    slug = add(store, backend, logging={"bodies": True})
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug)
        await pilot.press("X")
        assert isinstance(app.screen, Dig)  # nothing to clear, nothing to ask
        await call(app, slug, ("GET", "/api/a"), ("GET", "/api/b"))
        await until(pilot, lambda: reader.summary(store.home, slug).files == 2)
        await until(pilot, lambda: len(shown(app)) == 2)

        await pilot.press("X")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        said = cast("Confirm", app.screen).detail
        assert "log and full capture of Echo, 2 files" in said and "cannot be undone" in said
        await pilot.press("enter")  # no has the focus
        await until(pilot, lambda: isinstance(app.screen, Dig))
        assert reader.summary(store.home, slug).files == 2

        await pilot.press("X")
        await until(pilot, lambda: isinstance(app.screen, Confirm))
        await pilot.press("tab", "enter")
        proxy = app.supervisor.proxies[slug]
        await until(pilot, lambda: isinstance(app.screen, Dig) and not shown(app))
        await until(pilot, lambda: reader.summary(store.home, slug).files == 0)
        assert not proxy.history and proxy.stats.total == 0 and not proxy.stats.by_method
        assert "waiting for the first request" in text_of(app, "#summary")

        await call(app, slug, ("GET", "/api/c"))
        await until(pilot, lambda: shown(app) == ["GET /api/c"])
        assert proxy.stats.total == 1


async def test_what_is_in_flight_survives_a_clear(store):
    release = asyncio.Event()

    async def slow(request: web.Request) -> web.Response:
        await release.wait()
        return web.Response(text="ok")

    app_ = web.Application()
    app_.router.add_route("*", "/{path:.*}", slow)
    runner = web.AppRunner(app_)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    slug = add(store, f"http://127.0.0.1:{runner.addresses[0][1]}")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug)
        task = asyncio.create_task(call(app, slug, ("GET", "/api/slow")))
        proxy = app.supervisor.proxies[slug]
        await until(pilot, lambda: proxy.active)
        await app.supervisor.clear_logs(slug)
        assert len(proxy.history) == 1 and proxy.stats.active == 1
        release.set()
        await task
        await until(pilot, lambda: reader.access_entries(store.home, slug))
        assert proxy.stats.total == 1 and proxy.stats.active == 0
    await runner.cleanup()


async def test_settings_lead_to_the_docs(store, backend, monkeypatch):
    opened: list[str] = []
    monkeypatch.setattr("prehole.tui.app.browse", lambda url: opened.append(url) or True)
    slug = add(store, backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "settings")
        page = DOCS_URL + "reference/configuration/"
        await pilot.press("k")
        await until(pilot, lambda: opened == [page])

        fields = {f.setting.path: f for f in screen.query(Field)}
        fields["listen.external"].query_one(Toggle).focus()
        await until(pilot, lambda: "listen.external" in text_of(app, "#where"))
        await pilot.press("k")
        await until(pilot, lambda: opened[-1] == page + "#listen-external")

        box = fields["name"].query_one(Input)
        box.focus()
        await pilot.press("k")  # typed, not a command
        assert box.value.count("k") == 1 and len(opened) == 2
        await pilot.press("f1")
        await until(pilot, lambda: opened[-1] == page + "#name")

        await pilot.click("#where")
        await until(pilot, lambda: len(opened) == 4 and opened[-1] == page + "#name")


async def test_tables_are_edited_a_line_each(store, backend):
    slug = add(store, backend, client={"env": {"A_URL": "{url}"}})
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "settings")
        fields = {f.setting.path: f for f in screen.query(Field)}
        box = fields["client.env"].query_one(TextArea)
        assert box.text == "A_URL={url}"
        box.focus()
        box.text = "A_URL={url}\nB=a=b ;; c\n"
        await pilot.press("tab")
        await until(pilot, lambda: len(store.load(slug).client.env) == 2)
        assert store.load(slug).client.env == {"A_URL": "{url}", "B": "a=b ;; c"}

        box.focus()
        box.text = "not a pair"
        await pilot.press("ctrl+s")
        help_ = fields["client.env"].query_one(".help", Static)
        await until(pilot, lambda: "line 1" in str(help_.render()))
        assert "line 1" in str(help_.render()) and len(store.load(slug).client.env) == 2
        assert "extra variables" in str(await screen.query_one(SettingsTab).save_pending())
        box.text = "BAD NAME=x"
        await pilot.press("ctrl+s")
        await until(pilot, lambda: "letters" in str(help_.render()))

        headers = fields["headers.set"].query_one(TextArea)
        headers.focus()
        headers.text = "X-One: {secret:a}\nX-Two=2: two"
        await pilot.press("escape")
        await until(pilot, lambda: len(store.load(slug).headers.set) == 2)
        assert store.load(slug).headers.set == {"X-One": "{secret:a}", "X-Two": "2: two"}


async def test_the_third_tab_says_whose_credentials_these_are(store, backend):
    slug = add(store, backend)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        screen = await dug(app, pilot, slug, "signin")
        assert "adds nothing to requests" in text_of(app, "#about")
        assert "add headers" in text_of(app, "#about")
        tabs = [str(tab.label) for tab in screen.query(Tab)]
        assert "3 backend credentials" in tabs
        assert max(tab.region.right for tab in screen.query(Tab)) <= 80
        app.supervisor.proxies[slug].profile.headers.set["X-Key"] = "{secret:k}"
        screen.query_one(SignInTab).refresh_view()
        await pilot.pause()
        assert "every request it sends to 127.0.0.1" in text_of(app, "#about")


def box(app: PreholeApp, name: str) -> Snippet:
    return app.screen.query_one(f"#{name}", Snippet)


def github(store: Store, url: str) -> str:
    profile = RECIPES["github"].build(url)
    profile.name = "gh"
    slug = store.create(profile, assign_port=False)
    store.update_secrets(slug, lambda s: s.values.update(token="REAL"))
    return slug


async def test_connect_shows_the_tool_or_curl_for_the_chosen_shell(store, backend, monkeypatch):
    monkeypatch.setenv("SHELL", "/bin/bash")
    monkeypatch.setattr(ConnectTab, "system", "posix")
    slug = github(store, backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "connect")
        key = app.supervisor.proxies[slug].secrets.local_key
        url = app.supervisor.proxies[slug].url
        shown = text_of(app, "#vars")
        assert "GITHUB_API_URL" in shown and "PREHOLE_" not in shown and key not in shown
        assert "gh CLI variables, from the GitHub recipe" in box(app, "vars").border_title
        assert 'eval "$(prehole env gh)"' in text_of(app, "#set")
        assert 'gh api "$GITHUB_API_URL/user"' in text_of(app, "#run")
        assert "prehole exec gh -- gh repo view cli/cli" in text_of(app, "#exec")
        assert app.screen.query_one(ConnectTab).max_scroll_y == 0

        await pilot.press("c")
        assert f"export GITHUB_TOKEN={key}\n" in app.clipboard
        for press, wanted in (("s", "eval "), ("r", "gh api"), ("e", "prehole exec")):
            await pilot.press(press)
            assert app.clipboard.startswith(wanted)

        await pilot.press("t")
        shown = text_of(app, "#vars")
        assert "PREHOLE_KEY" in shown and "GITHUB" not in shown
        assert "general prehole variables" in box(app, "vars").border_title
        assert 'curl -H "Authorization: $PREHOLE_KEY" "$PREHOLE_URL/"' in text_of(app, "#run")

        await pilot.press("o")  # bash, then fish
        assert f"set -gx PREHOLE_URL {url};" in text_of(app, "#vars")
        assert "prehole env gh --shell fish | source" in text_of(app, "#set")
        await pilot.press("o")
        assert f'PREHOLE_URL="{url}"' in text_of(app, "#vars")
        assert not any(box(app, name).display for name in ("set", "run", "exec"))
        before = app.clipboard
        await pilot.press("r")
        assert app.clipboard == before

        # a click does what the keys do
        await pilot.click("#shell", offset=(3, 0))  # the first of them: bash
        await until(pilot, lambda: "export PREHOLE_URL" in text_of(app, "#vars"))
        await pilot.press("o")
        await pilot.click("#view", offset=(3, 0))
        await until(pilot, lambda: "set -gx GITHUB_API_URL" in text_of(app, "#vars"))
        await pilot.click("#exec")
        await until(pilot, lambda: app.clipboard.startswith("prehole exec gh -- gh repo"))
        await pilot.click("#to-settings")
        await until(pilot, lambda: app.screen.query_one(TabbedContent).active == "settings")

    kept = store.home.root / "ui.json"
    assert shell_of(store.home) is Shell.fish
    if os.name == "posix":
        assert kept.stat().st_mode & 0o777 == 0o600
    kept.write_text("{broken")
    assert shell_of(store.home) is Shell.bash


async def test_the_surface_copies_what_the_connect_tab_shows(store, backend):
    slug = github(store, backend)
    keep_shell(store.home, Shell.fish)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: isinstance(app.focused, ProxyCard))
        await pilot.press("c")
        assert "set -gx GITHUB_API_URL " in app.clipboard and "PREHOLE" not in app.clipboard
        assert slug


async def test_a_recipe_without_a_tool_has_no_chooser(store, backend):
    slug = add(
        store, backend, local_auth=LocalAuth(mode="basic"), client={"env": {"MINE_URL": "{url}"}}
    )
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await dug(app, pilot, slug, "connect")
        assert not app.screen.query_one("#view").display
        shown = text_of(app, "#vars")
        assert "MINE_URL" in shown and "PREHOLE_PASSWORD" in shown
        assert "this profile's own" in box(app, "vars").border_title
        assert "a username and password" in text_of(app, "#who")
        await pilot.press("t")
        assert "curl" in text_of(app, "#run")


@pytest.mark.parametrize(
    ("key", "mode", "said"),
    [
        ("github", "basic", "gh CLI needs “a key in a header”"),
        ("prefect", "header", "prefect CLI needs “username and password”"),
    ],
)
async def test_connect_says_when_the_local_sign_in_breaks_the_tool(store, backend, key, mode, said):
    profile = RECIPES[key].build(backend)
    profile.name = "it"
    profile.local_auth.mode = mode
    profile.client.env = {"MINE": "{url}"}
    slug = store.create(profile, assign_port=False)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await dug(app, pilot, slug, "connect")
        assert app.screen.query_one("#notice").display
        assert said in text_of(app, "#notice")
        assert not app.screen.query_one("#view").display
        shown = text_of(app, "#vars")
        assert "PREHOLE_URL" in shown and "MINE" in shown
        assert "GITHUB" not in shown and "PREFECT" not in shown
        assert "this profile's own" in box(app, "vars").border_title
        assert "curl" in text_of(app, "#run") and "curl" in text_of(app, "#exec")
        # nothing is wrong with a proxy that asks for nothing
        store.update(slug, lambda p: setattr(p.local_auth, "mode", "none") or p)
        await app.supervisor.refresh()
        app.screen.query_one(ConnectTab).refresh_view()
        assert not app.screen.query_one("#notice").display
        assert app.screen.query_one("#view").display


def test_the_sign_in_a_recipe_needs_comes_from_its_variables():
    for key in ("openai", "anthropic", "prefect", "github"):
        assert needed_sign_in(RECIPES[key].build("https://x.test")) is None
    profile = RECIPES["anthropic"].build()
    profile.local_auth.header = "X-Other"
    assert needed_sign_in(profile) == ("header", "x-api-key")
    # a profile that sets the variables its own way decides for itself
    profile = RECIPES["openai"].build()
    profile.local_auth.mode = "basic"
    assert needed_sign_in(profile) == ("header", "Authorization")
    profile.client.env = {"OPENAI_API_KEY": "{password}"}
    assert needed_sign_in(profile) is None


async def test_the_title_and_the_curl_view_count_the_profiles_own(store, backend):
    slug = github(store, backend)
    store.update(slug, lambda p: setattr(p.client, "env", {"MINE": "{url}"}) or p)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "connect")
        assert "from the GitHub recipe and this profile" in box(app, "vars").border_title
        await pilot.press("t")
        assert "MINE" in text_of(app, "#vars") and "GITHUB" not in text_of(app, "#vars")
        assert "this profile's own" in box(app, "vars").border_title


async def test_connect_for_wsl_beside_windows(store, backend, monkeypatch):
    opened = []
    monkeypatch.setattr("prehole.tui.app.browse", lambda url: opened.append(url) or True)
    monkeypatch.setattr(ConnectTab, "system", "posix")
    slug = github(store, backend)
    keep_shell(store.home, Shell.bash)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await dug(app, pilot, slug, "connect")
        tab = app.screen.query_one(ConnectTab)
        assert not tab.query_one("#wsl").display
        tab.system = "nt"
        tab.refresh_view()
        await pilot.pause()
        assert 'eval "$(prehole.exe env gh --shell bash)"' in text_of(app, "#set")
        assert "prehole.exe exec gh -- gh repo" in text_of(app, "#exec")
        assert "on the Windows side" in box(app, "exec").border_title
        assert "127.0.0.1 is not Windows" in text_of(app, "#wsl")
        assert tab.query_one("#wsl").size.height == 1
        await pilot.click("#wsl")
        await until(pilot, lambda: bool(opened))
        assert opened[0].endswith("guides/wsl-and-containers/#wsl-with-a-nat-network")
        await pilot.press("t")  # sh is not there for curl through exec
        assert not box(app, "exec").display
        assert "curl " in text_of(app, "#run")


async def test_connect_on_a_shut_proxy_that_picks_its_port(store, backend):
    slug = add(store, backend, enabled=False)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await dug(app, pilot, slug, "connect")
        assert "open it first" in text_of(app, "#notice")
        assert not any(box(app, name).display for name in ("vars", "set", "run"))
        assert box(app, "exec").display
        app.copy_to_clipboard("as it was")
        for key in "csr":
            await pilot.press(key)
        assert app.clipboard == "as it was"
        await pilot.press("e")
        assert app.clipboard.startswith("prehole")


async def test_the_shell_can_be_changed_when_it_cannot_be_kept(store, backend, monkeypatch):
    monkeypatch.setenv("SHELL", "/bin/bash")
    slug = add(store, backend)
    keep_shell(store.home, Shell.bash)
    (store.home.root / "ui.json").unlink()
    (store.home.root / "ui.json").mkdir()
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await dug(app, pilot, slug, "connect")
        await pilot.press("o")  # bash, then fish
        assert "set -gx PREHOLE_URL" in text_of(app, "#vars")
        assert shell_of(store.home) is Shell.fish


async def test_every_shell_can_be_clicked_on_a_narrow_screen(store, backend):
    slug = github(store, backend)
    app = PreholeApp(store)
    async with app.run_test(size=(60, 30)) as pilot:
        await dug(app, pilot, slug, "connect")
        shell = app.screen.query_one("#shell", Segments)
        assert shell.region.right <= 60 and len(shell.options) == 4
        at = 3  # after the key, and into the first word
        for value, label in shell.options.items():
            await pilot.click(shell, offset=(at, 0))
            at += len(label) + 2
            await until(pilot, lambda value=value: shell.value == value)


async def test_settings_keep_what_was_not_changed(store, backend):
    env = {"TAB_FREE": " x ", "PLAIN": "1"}
    slug = add(store, backend, client={"env": env, "exec_env": {"CERT": "line1\nB=2"}})
    store.update(slug, lambda p: setattr(p, "notes", "one\ntwo") or p)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "settings")
        fields = {f.setting.path: f for f in app.screen.query(Field)}
        box_ = fields["client.env"].query_one(TextArea)
        box_.focus()
        box_.text += "\nNEW=1"
        await pilot.press("tab")
        await until(pilot, lambda: "NEW" in store.load(slug).client.env)
        assert store.load(slug).client.env == {**env, "NEW": "1"}
        # what a line cannot hold is left to the file
        locked = fields["client.exec_env"]
        assert locked.query_one(TextArea).disabled and not locked.edited
        said = str(locked.query_one(".help", Static).render())
        assert "line break" in said and f"profiles/{slug}.toml" in said
        assert "client.exec_env" in said
        assert fields["notes"].query_one(Input).disabled
        assert await app.screen.query_one(SettingsTab).save_pending() is None
    assert store.load(slug).client.exec_env == {"CERT": "line1\nB=2"}
    assert store.load(slug).notes == "one\ntwo"


async def test_a_header_cannot_be_added_twice_in_another_case(store, backend):
    slug = add(store, backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await dug(app, pilot, slug, "settings")
        field = next(f for f in app.screen.query(Field) if f.setting.path == "headers.set")
        field.query_one(TextArea).focus()
        field.query_one(TextArea).text = "X-A: 1\nx-a: 2"
        await pilot.press("ctrl+s")
        await until(pilot, lambda: field.problem)
        assert "there twice" in str(field.query_one(".help", Static).render())
        assert not store.load(slug).headers.set


async def test_the_rules_tab_says_a_graphql_request_depends(store, backend):
    slug = github(store, backend)
    store.update(slug, lambda p: setattr(p.policy, "read_only", True) or p)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await dug(app, pilot, slug, "rules")
        assert not screen.query_one("#read_only_allow").has_class("-bad")
        screen.query_one("#try", Input).value = "POST /graphql"
        await pilot.pause()
        assert "only if it is a GraphQL query" in text_of(app, "#verdict")
        screen.query_one("#read_only_allow", TextArea).text = "GRAPHQL /graphql\nGRAPHQL /v2"
        await pilot.press("ctrl+s")
        await until(pilot, lambda: len(store.load(slug).policy.read_only_allow) == 2)

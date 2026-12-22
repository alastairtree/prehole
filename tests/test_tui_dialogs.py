"""The dialogs, driven in the real app against a real identity provider."""

from __future__ import annotations

import asyncio
import base64
import socket
import zlib
from contextlib import asynccontextmanager

import aiohttp
import pytest
from fake_idp import FakeIdP
from textual import events
from textual.widgets import Button, Input, Static

from prehole.profile import OAuth, Policy, Profile
from prehole.secrets import Secrets
from prehole.store import Store
from prehole.tui.app import PreholeApp
from prehole.tui.dialogs import AskSecrets, Confirm, ImportProfile, Info, SignIn
from prehole.tui.tunnel import Ask
from prehole.tui.where import WhereAmI
from prehole.tunnel import Kind, Question

SIZE = (120, 36)


@pytest.fixture
def store(home, monkeypatch):
    monkeypatch.setenv("PREHOLE_MOTION", "0")
    return Store(home)


@pytest.fixture
async def idp():
    async with FakeIdP() as server:
        yield server


@pytest.fixture
async def browser(monkeypatch):
    """What would have been opened in a browser, as it is asked for."""
    asked: asyncio.Queue[str] = asyncio.Queue()
    loop = asyncio.get_running_loop()

    def open_(url: str) -> bool:
        loop.call_soon_threadsafe(asked.put_nowait, url)
        return True

    monkeypatch.setattr("prehole.tui.app.browse", lambda url, wait=0: open_(url))
    return asked


@asynccontextmanager
async def running(store):
    app = PreholeApp(store)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.pause()
        yield app, pilot


async def show(app, pilot, screen) -> asyncio.Future:
    """Push a dialog; the future gets what it answers."""
    answer: asyncio.Future = asyncio.get_running_loop().create_future()
    app.push_screen(screen, answer.set_result)
    await pilot.pause()
    return answer


def text(app, selector: str) -> str:
    return str(app.screen.query_one(selector, Static).render())


def oauth_profile(store, idp, port: int = 0) -> str:
    profile = Profile(
        name="api", url="http://127.0.0.1:1", oauth=OAuth(issuer=idp.issuer, redirect_port=port)
    )
    return store.create(profile, assign_port=False)


@pytest.mark.parametrize(
    ("keys", "expected"),
    [(["enter"], False), (["escape"], False), (["tab", "enter"], True), (["right", "enter"], True)],
)
async def test_confirm_needs_a_deliberate_yes(store, keys, expected):
    async with running(store) as (app, pilot):
        answer = await show(app, pilot, Confirm("fill in [x]?", "It is removed.", "fill it in"))
        assert app.focused is app.screen.query_one("#no", Button)
        await pilot.press(*keys)
        assert await answer is expected


async def test_info_copies(store):
    async with running(store) as (app, pilot):
        answer = await show(app, pilot, Info("link", "for a friend", "prehole:abc"))
        await pilot.press("c")
        assert app.clipboard == "prehole:abc"
        await pilot.press("escape")
        await answer


async def test_ask_secrets_saves_them(store):
    slug = store.create(Profile(url="http://127.0.0.1:1"), assign_port=False)
    async with running(store) as (app, pilot):
        answer = await show(app, pilot, AskSecrets(slug, ["api_key", "other"]))
        first, second = app.screen.query(Input)
        assert first.password
        await pilot.press("a", "enter")
        assert app.focused is second  # not done until all are filled
        await pilot.press("b", "enter")
        assert await answer is True
    assert store.secrets(slug).values == {"api_key": "a", "other": "b"}


async def test_import_shows_the_risks_before_saving(store, tmp_path):
    shared = tmp_path / "friend.toml"
    shared.write_text('name = "theirs"\nurl = "http://api.example.com"\n')
    async with running(store) as (app, pilot):
        answer = await show(app, pilot, ImportProfile())
        box = app.screen.query_one("#source", Input)
        box.value = str(tmp_path / "missing.toml")
        await pilot.press("enter")
        assert "no readable file" in text(app, "#summary")
        box.value = str(shared)
        await pilot.pause()
        assert "unencrypted http" in text(app, "#summary")
        assert store.slugs() == []
        await pilot.press("enter")
        slug = await answer
        assert slug in app.supervisor.proxies
    assert store.load(slug).listen.port


async def test_import_takes_a_share_link_wrapped_over_lines(store, tmp_path):
    other = Store(type(store.home)(tmp_path / "friend"))
    made = other.create(Profile(url="https://api.example.com", policy=Policy(read_only=True)))
    link = other.share_link(made)
    async with running(store) as (app, pilot):
        answer = await show(app, pilot, ImportProfile())
        wrapped = "\n".join(link[i : i + 40] for i in range(0, len(link), 40))
        app.screen.query_one("#source", Input).post_message(events.Paste(wrapped))
        await pilot.pause()
        assert "read-only" in text(app, "#summary")
        await pilot.press("enter")
        assert store.load(await answer).policy.read_only


async def test_sign_in_through_the_browser(store, idp, browser):
    slug = oauth_profile(store, idp)
    async with running(store) as (app, pilot):
        answer = await show(app, pilot, SignIn(slug))
        url = await browser.get()
        await pilot.pause()
        await pilot.press("c")
        assert app.clipboard == url
        async with aiohttp.ClientSession() as session, session.get(url) as response:
            assert response.status == 200
        assert await answer is True
    assert store.secrets(slug).token.access_token in idp.access_tokens


async def test_sign_in_by_pasting_after_a_refusal(store, idp, browser):
    slug = oauth_profile(store, idp)
    idp.authorize_error = "access_denied"
    async with running(store) as (app, pilot):
        answer = await show(app, pilot, SignIn(slug))

        async def redirect() -> str:
            url = await browser.get()
            await pilot.pause()
            async with (
                aiohttp.ClientSession() as session,
                session.get(url, allow_redirects=False) as response,
            ):
                return response.headers["Location"]

        async def paste(address: str) -> None:
            await pilot.press("tab")
            app.screen.query_one("#paste", Input).value = address
            await pilot.press("enter")

        where = await redirect()
        await paste("http://127.0.0.1/callback?code=x&state=wrong")
        assert "not the address" in text(app, "#problem")
        await paste(where)
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert "that did not work" in text(app, "#status")

        idp.authorize_error = ""
        await pilot.press("enter")  # "try again" has the focus
        await paste(await redirect())
        assert await answer is True
    assert store.secrets(slug).token


async def test_escape_gives_the_port_back(store, idp, browser):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    slug = oauth_profile(store, idp, port)
    async with running(store) as (app, pilot):
        answer = await show(app, pilot, SignIn(slug))
        await browser.get()
        await pilot.press("escape")
        assert await answer is False
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", port))


async def test_sign_in_copies_the_address_nothing_could_open(store, idp, monkeypatch):
    monkeypatch.setattr("prehole.tui.app.browse", lambda url, wait=0: False)
    slug = oauth_profile(store, idp)
    async with running(store) as (app, pilot):
        await show(app, pilot, SignIn(slug))
        deadline = asyncio.get_running_loop().time() + 5
        while "code_challenge=" not in app.clipboard:
            assert asyncio.get_running_loop().time() < deadline, "timed out"
            await pilot.pause(0.05)
        assert "copied" in text(app, "#status")
        shown = text(app, "#address")
        assert shown[:40] in app.clipboard and "://" not in shown[:40]
        spans = app.screen.query_one("#address", Static).render_line(0)
        assert {s.style.link for s in spans if s.text.strip()} == {app.clipboard}
        await pilot.press("escape")


async def test_sign_in_without_a_browser_for_client_credentials(store, idp):
    profile = Profile(
        name="svc",
        url="http://127.0.0.1:1",
        oauth=OAuth(issuer=idp.issuer, client_id="service", flow="client_credentials"),
    )
    slug = store.create(profile, Secrets(client_secret=idp.client_secret), assign_port=False)
    async with running(store) as (app, pilot):
        answer = await show(app, pilot, SignIn(slug))
        assert await answer is True
    assert store.secrets(slug).token


async def test_an_import_with_hidden_characters_is_refused(store):
    link = 'url = "https://x"\n[backend]\nca_file = "/x\\u001b]52;c;aGk=\\u0007.pem"'
    async with running(store) as (app, pilot):
        await show(app, pilot, ImportProfile())
        packed = base64.urlsafe_b64encode(zlib.compress(link.encode())).decode()
        app.screen.query_one("#source", Input).value = f"prehole:{packed}"
        await pilot.pause()
        said = text(app, "#summary")
        assert "control characters" in said
        assert "\x1b" not in said
        await pilot.press("enter")
        assert not store.slugs()


async def test_dialogs_draw_outside_text_harmlessly(store):
    bad = "[/red] \x1b[31m \u202egpj"
    async with running(store) as (app, pilot):
        await show(app, pilot, Confirm(bad, bad, bad))
        shown = [str(w.render()) for w in app.screen.query("Static, Button")]
        shown.append(str(app.screen.query_one(".dialog").border_title))
        assert all("\x1b" not in s and "\u202e" not in s for s in shown)
        assert "[/red]" in shown[-1]


@pytest.mark.parametrize(
    "name", ["Confirm", "SignIn", "AskSecrets", "ImportProfile", "WhereAmI", "Ask"]
)
@pytest.mark.parametrize("turns", range(4))
@pytest.mark.parametrize("how", ["pop", "quit", "exit"])
async def test_a_dialog_can_be_taken_away_while_it_opens(store, name, turns, how):
    store.create(Profile(name="a", url="http://127.0.0.1:9"), slug="a")
    dialog = {
        "Confirm": lambda: Confirm("sure?", "really", "yes"),
        "SignIn": lambda: SignIn("a"),
        "AskSecrets": lambda: AskSecrets("a", ["key"]),
        "ImportProfile": ImportProfile,
        "WhereAmI": WhereAmI,
        "Ask": lambda: Ask(Question(Kind.PASSWORD, "me@server", "Password of me@server"), "a"),
    }[name]()
    async with running(store) as (app, pilot):
        surface = app.screen
        app.push_screen(dialog)
        for _ in range(turns):
            await asyncio.sleep(0)
        if how == "pop":
            app.pop_screen()
            await pilot.pause()
            assert app.screen is surface
        elif how == "quit":
            await app.action_quit()
        else:
            app.exit()
    assert not app.return_code  # 1 is for an error that stopped it

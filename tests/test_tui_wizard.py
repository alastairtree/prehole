"""The new-proxy wizard, end to end in the real app with real backends."""

from __future__ import annotations

import asyncio
import datetime
import ssl
import time
from contextlib import asynccontextmanager

import pytest
from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fake_idp import FakeIdP
from textual.widgets import Input, OptionList, Static, Switch

from prehole.engine.server import ProxyState
from prehole.profile import Profile
from prehole.store import Store
from prehole.tui.app import PreholeApp
from prehole.tui.dialogs import ImportProfile, SignIn
from prehole.tui.dig import Dig
from prehole.tui.wizard import Choice, Wizard, full_url, looks_like_url


@pytest.fixture
def store(home, monkeypatch):
    monkeypatch.setenv("PREHOLE_MOTION", "0")
    monkeypatch.setattr("prehole.tui.app.browse", lambda url, wait=0: True)
    return Store(home)


@asynccontextmanager
async def wizard(store, size=(120, 36)):
    app = PreholeApp(store)
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        app.new_proxy()
        await pilot.pause()
        yield app, pilot


def text(app, selector: str) -> str:
    return str(app.screen.query_one(selector, Static).render())


async def probed(app, pilot) -> None:
    await app.workers.wait_for_complete()
    await pilot.pause()


async def address(app, pilot, url: str) -> None:
    """Type an address in step 1 and wait until it has been looked at."""
    app.screen.query_one("#find", Input).value = url
    await pilot.press("enter")
    await probed(app, pilot)


def only_profile(store) -> tuple[str, Profile]:
    (slug,) = store.slugs()
    return slug, store.load(slug)


def test_what_counts_as_an_address():
    for yes in ("api.example.com", "https://x", "localhost:4200", "127.0.0.1:80/api"):
        assert looks_like_url(yes), yes
    for no in ("", "open", "api key", "github"):
        assert not looks_like_url(no), no
    assert full_url("localhost:4200") == "http://localhost:4200"
    assert full_url("example.com/x") == "https://example.com/x"


async def until(pilot, condition, timeout: float = 8) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        await pilot.pause(0.02)


async def test_enter_all_the_way(store, backend):
    async with wizard(store) as (app, pilot):
        await address(app, pilot, backend.url)
        assert "without asking for credentials" in text(app, "#probe")
        await pilot.press("enter")
        # nothing to ask for a key
        await until(pilot, lambda: "leash" in text(app, "#question"))
        await pilot.press("enter")
        await until(pilot, lambda: app.screen.query_one("#name", Input).value == "127.0.0.1")
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Dig))
        slug, profile = only_profile(store)
        assert app.supervisor.proxies[slug].state is ProxyState.RUNNING
    assert profile.url == backend.url
    assert profile.listen.port
    assert profile.local_auth.mode == "basic"
    assert not profile.policy.read_only


async def test_typing_filters_and_escape_steps_back(store, backend):
    async with wizard(store) as (app, pilot):
        await pilot.press(*"anthr")
        options = app.screen.query_one(OptionList)
        assert options.get_option_at_index(options.highlighted).id == "anthropic"
        await pilot.press("escape")  # first clears what was typed
        assert app.screen.query_one("#find", Input).value == ""
        await address(app, pilot, backend.url)
        await pilot.press("enter", "enter")
        await pilot.press("escape")
        assert "leash" in text(app, "#question")
        await pilot.press("escape")  # over the step that asked nothing
        assert "Where" in text(app, "#question")
        await pilot.press("escape", "escape", "escape")
        assert not isinstance(app.screen, Wizard)
    assert store.slugs() == []


async def test_single_sign_on_is_found(store):
    async with FakeIdP(path="/realms/platform") as idp:

        async def to_sign_in(request: web.Request) -> web.Response:
            raise web.HTTPFound(f"{idp.authorize_url}?client_id=web&response_type=code")

        site = web.Application()
        site.router.add_route("*", "/{path:.*}", to_sign_in)
        runner = web.AppRunner(site)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        url = f"http://127.0.0.1:{runner.addresses[0][1]}"
        try:
            async with wizard(store) as (app, pilot):
                await address(app, pilot, url)
                assert 'Keycloak, realm "platform"' in text(app, "#probe")
                await pilot.press("enter")
                assert app.screen.query_one("#field-0", Input).value == idp.issuer
                assert app.screen.query_one("#field-1", Input).value == "prehole"
                assert app.screen.query_one("#field-2", Input).password
                assert "http://127.0.0.1:7734/callback" in text(app, "#help")
                await pilot.press("enter", "down", "enter", "enter")
                await pilot.pause()
                assert isinstance(app.screen, SignIn)
                assert isinstance(app.screen_stack[-2], Dig)
                await pilot.press("escape")
                await pilot.pause()
                _, profile = only_profile(store)
        finally:
            await runner.cleanup()
    assert profile.oauth.issuer == idp.issuer
    assert profile.recipe == "oidc"
    assert profile.policy.read_only


async def test_an_api_key(store, backend):
    async with wizard(store) as (app, pilot):
        await pilot.press("down", "down", "enter")  # "API key"
        app.screen.query_one("#address", Input).value = backend.url
        await pilot.press("enter")
        await probed(app, pilot)
        await pilot.press("enter")  # no key yet
        assert "needs the API key" in text(app, "#help")
        await pilot.press(*"k3y", "enter")
        await pilot.press("enter", "tab", "tab", "right", "enter")
        await pilot.pause()
        slug, profile = only_profile(store)
    assert profile.headers.set == {"X-API-Key": "{secret:api_key}"}
    assert profile.local_auth.mode == "header"
    assert store.secrets(slug).values == {"api_key": "k3y"}


async def test_basic_authentication_is_offered_when_asked_for(store, backend):
    async def challenge(request: web.Request) -> web.Response:
        return web.Response(status=401, headers={"WWW-Authenticate": 'Basic realm="x"'})

    backend.routes["/"] = challenge
    async with wizard(store) as (app, pilot):
        await address(app, pilot, backend.url)
        await pilot.press("enter", *"ada", "enter", *"pw", "enter", "enter", "enter")
        await pilot.pause()
        slug, profile = only_profile(store)
    assert profile.headers.set == {"Authorization": "Basic {secret:basic}"}
    assert store.secrets(slug).values == {"basic": "YWRhOnB3"}


async def test_going_on_before_the_answer_is_in(store, backend):
    answer = asyncio.Event()

    async def slow_challenge(request: web.Request) -> web.Response:
        await answer.wait()
        return web.Response(status=401, headers={"WWW-Authenticate": 'Bearer realm="x"'})

    backend.routes["/"] = slow_challenge
    async with wizard(store) as (app, pilot):
        app.screen.query_one("#find", Input).value = backend.url
        await pilot.press("enter", "enter")
        assert "listening" in text(app, "#help")
        answer.set()
        await probed(app, pilot)
        assert app.screen.query_one("#field-0", Input).border_title == "token"


async def test_nothing_there_still_lets_you_go_on(store):
    async with wizard(store) as (app, pilot):
        await address(app, pilot, "http://127.0.0.1:1")
        assert "nothing answers there (yet)" in text(app, "#probe")
        await pilot.press("enter")
        assert "leash" in text(app, "#question")


async def test_a_taken_port_is_said(store, backend):
    store.create(Profile(name="first", url=backend.url, listen={"port": 7999}))
    async with wizard(store) as (app, pilot):
        await address(app, pilot, backend.url)
        await pilot.press("enter", "enter")
        app.screen.query_one("#port", Input).value = "7999"
        await pilot.press("enter")
        assert "belongs to first" in text(app, "#help")
    assert len(store.slugs()) == 1


def self_signed(tmp_path) -> ssl.SSLContext:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert, private = tmp_path / "c.pem", tmp_path / "k.pem"
    cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, private)
    return context


async def test_a_self_signed_certificate_is_not_trusted_unless_said(store, tmp_path):
    async def hello(request: web.Request) -> web.Response:
        return web.Response()

    site = web.Application()
    site.router.add_get("/", hello)
    runner = web.AppRunner(site)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0, ssl_context=self_signed(tmp_path)).start()
    url = f"https://127.0.0.1:{runner.addresses[0][1]}"
    try:
        async with wizard(store) as (app, pilot):
            await address(app, pilot, url)
            switch = app.screen.query_one("#trust", Switch)
            assert app.screen.query_one("#trust-row").display
            assert not switch.value
            app.screen.query_one("#address", Input).focus()
            await pilot.press("enter")  # does not go past it without a word
            await pilot.pause()
            assert app.focused is switch and "space trusts it" in text(app, "#help")
            await pilot.press("space")
            await pilot.pause()
            await probed(app, pilot)
            assert "without asking for credentials" in text(app, "#probe")
            assert app.focused is app.screen.query_one("#address", Input)
            await pilot.press("enter", "enter", "enter")
            await pilot.pause()
            _, profile = only_profile(store)
    finally:
        await runner.cleanup()
    assert not profile.backend.verify_tls


async def test_import_from_a_friend(store, tmp_path, backend):
    shared = tmp_path / "friend.toml"
    shared.write_text(f'name = "theirs"\nurl = "{backend.url}"\n')
    async with wizard(store) as (app, pilot):
        options = app.screen.query_one(OptionList)
        options.highlighted = options.option_count - 1
        await pilot.press("enter")
        assert isinstance(app.screen, ImportProfile)
        app.screen.query_one("#source", Input).value = str(shared)
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, Dig)
    assert only_profile(store)[1].name == "theirs"


async def test_small_terminal_hides_the_hole(store):
    async with wizard(store, size=(80, 24)) as (app, _):
        assert not app.screen.query_one("#shaft").display
        assert app.screen.query_one("#help").region.bottom <= 23
        assert app.screen.query_one(Choice)


@pytest.mark.parametrize("width", [80, 100, 109, 110, 120])
async def test_nothing_is_cut_off_at_any_width(store, width):
    async with wizard(store, size=(width, 36)) as (app, _):
        screen = app.screen
        assert screen.has_class("-narrow") is (width < 110)
        for widget in ("#column", "#find", "#recipes"):
            region = screen.query_one(widget).region
            assert region.x >= 0 and region.right <= width, widget


async def test_typing_import_chooses_importing(store):
    async with wizard(store) as (app, pilot):
        await pilot.press(*"import", "enter")
        await pilot.pause()
        assert isinstance(app.screen, ImportProfile)


async def test_q_on_the_leash_does_not_quit(store, backend):
    async with wizard(store) as (app, pilot):
        await address(app, pilot, backend.url)
        await pilot.press("enter")  # leave the address
        await pilot.pause()
        assert app.screen.query_one("#leash").has_focus
        await pilot.press("q")
        await pilot.pause()
        assert app.is_running
        assert isinstance(app.screen, Wizard)
        assert app.return_code is None

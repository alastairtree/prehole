from __future__ import annotations

import asyncio
import re
import socket
import threading
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import aiohttp
import pytest
from fake_idp import FakeIdP

from prehole.auth.discovery import AuthError
from prehole.auth.login import LoginFlow, login
from prehole.cli.auth import _other_hosts
from prehole.paths import Home
from prehole.profile import OAuth, Profile
from prehole.secrets import Secrets
from prehole.store import Store


@pytest.fixture
async def idp():
    async with FakeIdP() as server:
        yield server


@pytest.fixture
def store(tmp_path):
    return Store(Home(tmp_path / "home"))


def make(store: Store, idp: FakeIdP, *, secret: str = "", **oauth: Any) -> str:
    settings: dict[str, Any] = {"issuer": idp.issuer, "redirect_port": 0, **oauth}
    profile = Profile(name="api", url="http://127.0.0.1:1", oauth=OAuth(**settings))
    return store.create(profile, Secrets(client_secret=secret), assign_port=False)


def quiet(url: str) -> bool:
    return False


async def get(url: str, **kwargs) -> tuple[int, str, dict[str, str]]:
    async with aiohttp.ClientSession() as session, session.get(url, **kwargs) as response:
        return response.status, await response.text(), dict(response.headers)


async def redirect_of(url: str) -> str:
    async with aiohttp.ClientSession() as session, session.get(url, allow_redirects=False) as r:
        assert r.status == 302, await r.text()
        return r.headers["Location"]


async def test_the_whole_flow(store, idp):
    slug = make(store, idp)
    opened: list[str] = []
    async with LoginFlow(slug, store, open_browser=lambda u: opened.append(u) or True) as flow:
        assert opened == [flow.authorize_url]
        assert flow.browser_opened
        status, page, headers = await get(flow.authorize_url)
        token = await flow.wait()
    assert status == 200
    assert "You're through." in page
    assert "history.replaceState" in page
    assert "prefers-reduced-motion" in page
    assert not re.search(r"(src|href)=|https?://", page)
    assert headers["Cache-Control"] == "no-store"
    nonce = re.search(r"script-src 'nonce-([^']+)'", headers["Content-Security-Policy"])
    assert nonce and f'<script nonce="{nonce[1]}">' in page
    assert token.refresh_token
    asked = idp.authorize_requests[0]
    assert asked["code_challenge_method"] == "S256"
    assert asked["scope"] == "openid"
    assert asked["nonce"]


async def test_login_saves_the_token(store, idp):
    slug = make(store, idp, audience="thing", extra_params={"prompt": "consent"})
    browsing: list[asyncio.Task] = []
    token = await login(
        slug,
        store,
        open_browser=quiet,
        on_url=lambda u: browsing.append(asyncio.create_task(get(u))),
    )
    assert (await browsing[0])[0] == 200
    assert store.secrets(slug).token == token
    assert idp.authorize_requests[0]["audience"] == "thing"
    assert idp.authorize_requests[0]["prompt"] == "consent"


async def test_confidential_client_on_localhost(store, idp):
    slug = make(
        store, idp, secret=idp.client_secret, client_id="service", redirect_host="localhost"
    )
    async with LoginFlow(slug, store, open_browser=quiet) as flow:
        assert flow.redirect_uri.startswith("http://localhost:")
        assert (await get(flow.authorize_url))[0] == 200
        await flow.wait()
    assert idp.token_requests[0]["authorization"].startswith("Basic ")


async def test_strangers_cannot_break_or_finish_it(store, idp):
    slug = make(store, idp)
    async with LoginFlow(slug, store, open_browser=quiet) as flow:
        base = flow.redirect_uri
        state = parse_qs(urlsplit(flow.authorize_url).query)["state"][0]
        assert (await get(f"{base}?code=x&state=wrong"))[0] == 400
        assert (await get(f"{base}?error=access_denied"))[0] == 400
        assert (await get(f"{base}?state=%F0%9F%95%B3&code=1"))[0] == 400
        assert (await get(base.replace("/callback", "/other")))[0] == 404
        assert (await get(f"{base}?state={state}"))[0] == 400
        rebound = await get(f"{base}?code=x&state={state}", headers={"Host": "evil.example"})
        assert rebound[0] == 421
        assert (await get(flow.authorize_url))[0] == 200
        await flow.wait()


async def test_pasting_the_address(store, idp):
    slug = make(store, idp)
    async with LoginFlow(slug, store, open_browser=quiet) as flow:
        landed = await redirect_of(flow.authorize_url)
        with pytest.raises(AuthError, match="paste all"):
            await flow.submit("http://127.0.0.1/callback?code=abc&state=nope")
        with pytest.raises(AuthError, match="paste all"):
            await flow.submit("gibberish")
        await flow.submit(f"  {landed}\n")
        assert (await flow.wait()).access_token


@pytest.mark.parametrize(
    ("change", "match"),
    [
        ({"authorize_error": "access_denied"}, "refused"),
        ({"nonce_override": "other"}, "nonce"),
        ({"token_failures": [(400, {"error": "invalid_client"})]}, "client_id"),
        (
            {
                "token_failures": [
                    (400, {"error": "invalid_grant", "error_description": "Bad redirect_uri"})
                ]
            },
            "register http://127.0.0.1:0/callback",
        ),
        ({"token_failures": [(502, "bad gateway")]}, "502"),
    ],
)
async def test_provider_errors_are_explained(store, idp, change, match):
    for name, value in change.items():
        setattr(idp, name, value)
    slug = make(store, idp)
    async with LoginFlow(slug, store, open_browser=quiet) as flow:
        status, page, _ = await get(flow.authorize_url)
        assert status == 400
        assert "<b>no</b>" not in page  # escaped
        with pytest.raises(AuthError, match=match):
            await flow.wait()
    assert store.secrets(slug).token is None


async def test_answer_from_another_issuer(store, idp):
    slug = make(store, idp)
    async with LoginFlow(slug, store, open_browser=quiet) as flow:
        landed = urlsplit(await redirect_of(flow.authorize_url))
        query = {k: v[0] for k, v in parse_qs(landed.query).items()}
        query["iss"] = "http://127.0.0.1:1/evil"
        with pytest.raises(AuthError, match="different provider"):
            await flow.submit("?" + urlencode(query))
    assert not idp.token_requests


async def test_nothing_secret_in_errors(store, idp):
    slug = make(store, idp)
    async with LoginFlow(slug, store, open_browser=quiet) as flow:
        landed = await redirect_of(flow.authorize_url)
        code = parse_qs(urlsplit(landed).query)["code"][0]
        idp.token_failures = [
            (400, {"error": "invalid_grant", "error_description": f"bad code {code}"})
        ]
        with pytest.raises(AuthError) as error:
            await flow.submit(landed)
    assert code not in str(error.value)


async def test_timeout_and_busy_port(store, idp):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        port = taken.getsockname()[1]
        slug = make(store, idp, redirect_port=port)
        with pytest.raises(AuthError, match=rf"port {port}.*redirect_port"):
            await LoginFlow(slug, store, open_browser=quiet).start()
    async with LoginFlow(slug, store, open_browser=quiet) as flow:
        with pytest.raises(AuthError, match="timed out"):
            await flow.wait(timeout=0.05)


async def test_client_credentials_has_no_browser(store, idp):
    slug = make(
        store, idp, secret=idp.client_secret, client_id="service", flow="client_credentials"
    )
    token = await login(slug, store, open_browser=lambda u: pytest.fail("opened a browser"))
    assert token.access_token and not token.refresh_token
    with pytest.raises(AuthError, match="client credentials"):
        await LoginFlow(slug, store).start()


async def refused(url: str) -> bool:
    try:
        await get(url)
    except aiohttp.ClientConnectionError:
        return True
    return False


async def test_cancelling_start_closes_the_listener(store, idp):
    release = threading.Event()
    opened: list[str] = []
    slug = make(store, idp)
    flow = LoginFlow(slug, store, open_browser=lambda u: opened.append(u) or release.wait(10))
    task = asyncio.create_task(flow.start())
    async with asyncio.timeout(10):
        while not opened:
            await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    release.set()
    assert await refused(flow.redirect_uri)


async def test_a_browser_that_never_returns_does_not_block(store, idp):
    release = threading.Event()
    slug = make(store, idp)
    try:
        async with asyncio.timeout(5):
            async with LoginFlow(slug, store, open_browser=lambda u: release.wait(30)) as flow:
                assert not flow.browser_opened
    finally:
        release.set()


async def test_deleted_during_a_login_stays_deleted(store, idp):
    slug = make(store, idp)
    browsing: list[asyncio.Task] = []

    def visit(url: str) -> None:
        store.delete(slug)
        browsing.append(asyncio.create_task(get(url)))

    with pytest.raises(AuthError, match="deleted"):
        await login(slug, store, open_browser=quiet, on_url=visit)
    await browsing[0]
    assert not store.home.secrets_file(slug).exists()


@pytest.mark.parametrize(
    ("oauth", "expected"),
    [
        ({"issuer": "https://sso.example"}, []),
        ({"issuer": "https://sso.example", "token_url": "https://sso.example/t"}, []),
        (
            {"issuer": "https://sso.example", "token_url": "https://evil.example/t"},
            ["evil.example"],
        ),
    ],
)
def test_login_says_where_else_tokens_come_from(oauth, expected):
    assert _other_hosts(OAuth(**oauth)) == expected

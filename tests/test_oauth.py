from __future__ import annotations

import asyncio
import threading
import time
from typing import Any

import aiohttp
import pytest
from fake_idp import FakeIdP

from prehole.auth.base import AuthState, SignInRequired
from prehole.auth.discovery import AuthError
from prehole.auth.login import login
from prehole.auth.oauth import OAuthAuthenticator, ProviderUnavailable, logout
from prehole.paths import Home
from prehole.profile import OAuth, Profile
from prehole.secrets import Secrets, Token
from prehole.store import Store


class Clock:
    def __init__(self) -> None:
        self.now = time.time()

    def __call__(self) -> float:
        return self.now


class Changes:
    def __init__(self) -> None:
        self.messages: list[str] = []
        self._new = asyncio.Event()

    def __call__(self, message: str) -> None:
        self.messages.append(message)
        self._new.set()

    async def wait_for(self, start: str) -> str:
        async with asyncio.timeout(10):
            while True:
                for message in self.messages:
                    if message.startswith(start):
                        return message
                self._new.clear()
                await self._new.wait()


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


async def browse(url: str) -> None:
    async with aiohttp.ClientSession() as session, session.get(url) as response:
        assert response.status == 200, await response.text()


async def sign_in(store: Store, slug: str) -> Token:
    urls: asyncio.Queue[str] = asyncio.Queue()
    task = asyncio.create_task(
        login(slug, store, open_browser=lambda url: False, on_url=urls.put_nowait)
    )
    await browse(await urls.get())
    return await task


def bearer(token: Token) -> dict[str, str]:
    return {"Authorization": f"Bearer {token.access_token}"}


async def test_signs_with_the_stored_token(store, idp):
    slug = make(store, idp)
    token = await sign_in(store, slug)
    auth = OAuthAuthenticator(slug, store)
    assert await auth.headers() == bearer(token)
    status = auth.status()
    assert status.state is AuthState.READY
    assert status.user == "alice"
    assert status.signed_in_at == token.signed_in_at
    assert token.refresh_token in auth.credentials()


async def test_no_token_needs_sign_in(store, idp):
    slug = make(store, idp)
    auth = OAuthAuthenticator(slug, store)
    with pytest.raises(SignInRequired, match=f"prehole login {slug}"):
        await auth.headers()
    assert auth.status().state is AuthState.SIGN_IN


async def test_refreshes_on_demand_once(store, idp):
    slug = make(store, idp)
    first = await sign_in(store, slug)
    clock = Clock()
    auth = OAuthAuthenticator(slug, store, clock=clock)
    clock.now += 301
    results = await asyncio.gather(*(auth.headers() for _ in range(10)))
    assert len({r["Authorization"] for r in results}) == 1
    assert results[0] != bearer(first)
    assert [r["grant_type"] for r in idp.token_requests] == ["authorization_code", "refresh_token"]
    saved = store.secrets(slug).token
    assert saved and saved.refresh_token != first.refresh_token
    assert saved.signed_in_at == first.signed_in_at


async def test_refreshes_in_the_background_before_expiry(store, idp):
    slug = make(store, idp)
    await sign_in(store, slug)
    clock, changes = Clock(), Changes()
    auth = OAuthAuthenticator(slug, store, changes, clock=clock)
    await auth.start()
    try:
        assert len(idp.token_requests) == 1
        clock.now += 250  # inside the last 60 s of 300, not yet expired
        auth.wake()
        await changes.wait_for("token refreshed")
        assert len(idp.token_requests) == 2
    finally:
        await auth.close()


async def test_refreshes_before_the_session_itself_ends(store, idp):
    idp.access_lifetime, idp.refresh_lifetime = 3600, 100
    slug = make(store, idp)
    await sign_in(store, slug)
    clock, changes = Clock(), Changes()
    auth = OAuthAuthenticator(slug, store, changes, clock=clock)
    clock.now += 90
    await auth.start()
    try:
        await changes.wait_for("token refreshed")
    finally:
        await auth.close()


async def test_two_processes_do_not_reuse_a_rotated_refresh_token(store, idp):
    slug = make(store, idp)
    await sign_in(store, slug)
    clock = Clock()
    first = OAuthAuthenticator(slug, store, clock=clock)
    other = OAuthAuthenticator(slug, Store(store.home), clock=clock)
    await first.headers()
    await other.headers()
    clock.now += 301
    a, b = await asyncio.gather(first.headers(), other.headers())
    assert a == b
    assert idp.reuse_detected == 0
    assert len(idp.token_requests) == 2
    clock.now += 301
    assert await first.headers() != a
    assert await other.headers() == await first.headers()
    assert idp.reuse_detected == 0


async def test_waits_for_another_holder_of_the_lock(store, idp):
    slug = make(store, idp)
    await sign_in(store, slug)
    clock = Clock()
    clock.now += 301
    auth = OAuthAuthenticator(slug, store, clock=clock)
    elsewhere = Store(store.home).secrets_lock(slug)
    held = asyncio.Event()

    def hold(release) -> None:
        with elsewhere:
            loop.call_soon_threadsafe(held.set)
            release.wait(10)

    loop = asyncio.get_running_loop()
    release = threading.Event()
    holder = loop.run_in_executor(None, hold, release)
    await held.wait()
    request = asyncio.create_task(auth.headers())
    done, _ = await asyncio.wait([request], timeout=0.2)
    assert not done
    release.set()
    await holder
    assert await request
    assert len(idp.token_requests) == 2


async def test_provider_that_omits_the_refresh_token_keeps_it(store, idp):
    idp.rotate = False
    slug = make(store, idp)
    first = await sign_in(store, slug)
    clock = Clock()
    clock.now += 301
    auth = OAuthAuthenticator(slug, store, clock=clock)
    await auth.headers()
    saved = store.secrets(slug).token
    assert saved and saved.refresh_token == first.refresh_token
    assert saved.access_token != first.access_token


async def test_refused_refresh_asks_for_sign_in_and_recovers(store, idp):
    slug = make(store, idp)
    await sign_in(store, slug)
    idp.forget_sessions()
    clock, changes = Clock(), Changes()
    auth = OAuthAuthenticator(slug, store, changes, clock=clock)
    clock.now += 301
    with pytest.raises(SignInRequired, match="prehole login") as error:
        await auth.headers()
    with pytest.raises(SignInRequired):
        await auth.headers()
    assert len(idp.token_requests) == 2  # it does not keep asking
    assert auth.status().state is AuthState.SIGN_IN
    await changes.wait_for("sign-in needed")
    saved = store.secrets(slug).token
    assert saved and not saved.refresh_token
    for secret in (saved.access_token, *idp.refresh_tokens):
        assert secret not in str(error.value)

    token = await sign_in(store, slug)
    auth.reload(store.secrets(slug))
    clock.now = time.time()
    assert await auth.headers() == bearer(token)
    assert auth.status().state is AuthState.READY


async def test_picks_up_a_new_login_before_giving_up(store, idp):
    slug = make(store, idp)
    await sign_in(store, slug)
    clock = Clock()
    auth = OAuthAuthenticator(slug, store, clock=clock)
    await auth.headers()
    idp.forget_sessions()
    token = await sign_in(store, slug)  # another terminal
    clock.now += 100
    assert await auth.rejected(await auth.headers())
    assert await auth.headers() == bearer(token)


@pytest.mark.parametrize(
    "failure",
    [
        (503, "maintenance"),
        (429, {"error": "slow_down"}),
        (403, "<html>blocked</html>"),
        (400, {"error": "temporarily_unavailable"}),
    ],
)
async def test_trouble_keeps_a_valid_token(store, idp, failure):
    slug = make(store, idp)
    first = await sign_in(store, slug)
    clock = Clock()
    auth = OAuthAuthenticator(slug, store, clock=clock)
    clock.now += 297  # within the leeway: tries to refresh, still valid
    idp.token_failures = [failure]
    assert await auth.headers() == bearer(first)
    assert auth.status().state is AuthState.READY
    assert "retry" in auth.status().detail
    clock.now += 10
    idp.token_failures = [failure]
    with pytest.raises(ProviderUnavailable):
        await auth.headers()
    assert await auth.headers() != bearer(first)


async def test_background_retries_after_trouble(store, idp):
    slug = make(store, idp)
    await sign_in(store, slug)
    clock, changes = Clock(), Changes()
    clock.now += 250
    auth = OAuthAuthenticator(slug, store, changes, clock=clock)
    auth.max_backoff = 0.01
    auth.min_interval = 0.0
    idp.token_failures = [(500, "x"), (500, "x")]
    await auth.start()
    try:
        await changes.wait_for("token refreshed")
        assert len(idp.token_requests) == 4
    finally:
        await auth.close()


async def test_rejected_refreshes_once(store, idp):
    slug = make(store, idp)
    first = await sign_in(store, slug)
    auth = OAuthAuthenticator(slug, store)
    used = await auth.headers()
    results = await asyncio.gather(auth.rejected(used), auth.rejected(used))
    assert results == [True, True]
    assert len(idp.token_requests) == 2
    assert await auth.rejected(bearer(first))  # already changed
    assert not await auth.rejected(await auth.headers())  # just refreshed: give up
    assert len(idp.token_requests) == 2


async def test_rejected_with_a_dead_session_leads_to_sign_in(store, idp):
    slug = make(store, idp)
    await sign_in(store, slug)
    auth = OAuthAuthenticator(slug, store)
    used = await auth.headers()
    idp.forget_sessions()
    assert await auth.rejected(used)
    with pytest.raises(SignInRequired):
        await auth.headers()


async def test_rejected_without_a_refresh_token_passes_the_401_on(store, idp):
    idp.refresh_lifetime = None
    slug = make(store, idp)
    await sign_in(store, slug)
    store.update_secrets(slug, lambda s: setattr(s.token, "refresh_token", ""))
    auth = OAuthAuthenticator(slug, store)
    assert not await auth.rejected(await auth.headers())
    assert await auth.headers()


async def test_reload_and_sign_out(store, idp):
    slug = make(store, idp)
    changes = Changes()
    auth = OAuthAuthenticator(slug, store, changes)
    await auth.start()
    try:
        token = await sign_in(store, slug)
        auth.reload(store.secrets(slug))
        assert await auth.headers() == bearer(token)
        assert await logout(slug, store) is True
        assert idp.revoked == [token.refresh_token, token.access_token]
        assert store.secrets(slug).token is None
        auth.reload(store.secrets(slug))
        with pytest.raises(SignInRequired):
            await auth.headers()
        assert changes.messages == ["signed in", "signed out"]
    finally:
        await auth.close()
    assert await logout(slug, store) is False


async def test_logout_uses_end_session_without_revocation(store, idp):
    idp.metadata = {"revocation_endpoint": None}
    slug = make(store, idp)
    token = await sign_in(store, slug)
    assert await logout(slug, store)
    assert idp.logouts == [token.refresh_token]


async def test_logout_works_with_the_provider_gone(store):
    async with FakeIdP() as gone:
        slug = make(store, gone)
        await sign_in(store, slug)
    assert await logout(slug, store) is False
    assert store.secrets(slug).token is None


async def test_client_credentials(store, idp):
    slug = make(
        store,
        idp,
        secret=idp.client_secret,
        client_id="service",
        flow="client_credentials",
        scopes=["api"],
    )
    clock, changes = Clock(), Changes()
    auth = OAuthAuthenticator(slug, store, changes, clock=clock)
    await auth.start()
    try:
        await changes.wait_for("token obtained")
        first = await auth.headers()
        clock.now += 301
        assert await auth.headers() != first
        assert idp.token_requests[-1]["scope"] == "api"
        assert idp.token_requests[-1]["authorization"].startswith("Basic ")
    finally:
        await auth.close()


async def test_client_credentials_with_a_wrong_secret(store, idp):
    slug = make(store, idp, secret="nope", client_id="service", flow="client_credentials")
    auth = OAuthAuthenticator(slug, store)
    with pytest.raises(SignInRequired, match="client_id") as error:
        await auth.headers()
    assert "nope" not in str(error.value)
    with pytest.raises(AuthError):
        await login(slug, store)
    store.update_secrets(slug, lambda s: setattr(s, "client_secret", idp.client_secret))
    auth.reload(store.secrets(slug))
    assert await auth.headers()


async def test_client_secret_post_when_the_provider_says_so(store, idp):
    idp.auth_methods = ["client_secret_post"]
    slug = make(
        store, idp, secret=idp.client_secret, client_id="service", flow="client_credentials"
    )
    token = await login(slug, store)
    assert store.secrets(slug).token == token
    assert idp.token_requests[-1]["client_secret"] == idp.client_secret
    assert not idp.token_requests[-1]["authorization"]


async def test_opaque_tokens_and_unknown_lifetime(store, idp):
    slug = make(store, idp)
    store.update_secrets(slug, lambda s: setattr(s, "token", Token(access_token="opaque")))
    auth = OAuthAuthenticator(slug, store)
    assert await auth.headers() == {"Authorization": "Bearer opaque"}
    status = auth.status()
    assert (status.state, status.user, status.expires_at) == (AuthState.READY, "", None)


async def test_expiry_from_the_jwt(store, idp):
    idp.send_expires_in = False
    slug = make(store, idp)
    token = await sign_in(store, slug)
    assert token.expires_at and abs(token.expires_at - time.time() - 300) < 30


async def test_sends_the_id_token(store, idp):
    slug = make(store, idp, send="id_token")
    token = await sign_in(store, slug)
    auth = OAuthAuthenticator(slug, store)
    assert await auth.headers() == {"Authorization": f"Bearer {token.id_token}"}

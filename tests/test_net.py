import gzip
import json

import aiohttp
import pytest
from aiohttp import web

from prehole import net
from prehole.profile import Backend

PROXY_VARS = ("http_proxy", "https_proxy", "all_proxy", "no_proxy")


@pytest.fixture
def env(monkeypatch):
    for name in PROXY_VARS:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)
    return monkeypatch


def test_is_loopback():
    for host in ("localhost", "a.localhost.", "127.0.0.5", "::1", "[::1]", "::ffff:127.0.0.1"):
        assert net.is_loopback(host), host
    for host in ("example.com", "localhost.example.com", "10.0.0.1", "0.0.0.0", ""):
        assert not net.is_loopback(host), host


def test_proxy_for(env):
    env.setenv("HTTPS_PROXY", "user:pw@proxy:3128")
    env.setenv("ALL_PROXY", "socks5://other:1")
    env.setenv("NO_PROXY", ".internal,direct.example.com")
    assert net.proxy_for("https://api.example.com/x") == "http://user:pw@proxy:3128"
    assert net.proxy_for("wss://api.example.com") == "http://user:pw@proxy:3128"
    with pytest.raises(aiohttp.ClientConnectionError, match="SOCKS proxies are not supported"):
        net.proxy_for("http://api.example.com")  # only SOCKS for http: never go direct
    for url in ("https://direct.example.com", "https://a.internal:8443", "https://x.localhost"):
        assert net.proxy_for(url) is None, url
    env.setenv("HTTP_PROXY", "http://plain:80")
    assert net.proxy_for("http://api.example.com") == "http://plain:80"
    assert net.proxy_for("http://127.0.0.1:5") is None


async def serve():
    async def echo(request):
        headers = {"Content-Encoding": "gzip", "Set-Cookie": "a=1", "X-Big": "b" * 40000}
        data = {"headers": dict(request.headers)}
        return web.Response(body=gzip.compress(json.dumps(data).encode()), headers=headers)

    app = web.Application(handler_args={"max_field_size": 65536})
    app.router.add_route("*", "/", echo)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    return runner, runner.addresses[0][1]


async def test_sessions(env):
    env.setenv("HTTP_PROXY", "http://127.0.0.1:1")  # must be ignored by the sessions
    runner, port = await serve()
    url = f"http://api.localhost:{port}/"
    try:

        async def chunks():
            yield b"x"

        async with net.new_session(Backend()) as session:
            async with session.post(url, data=chunks()) as response:
                raw = await response.read()
                assert response.headers["X-Big"] == "b" * 40000
            sent = gzip.decompress(raw).decode()
            for name in ("User-Agent", "Accept", "Content-Type", "Cookie"):
                assert f'"{name}' not in sent
            assert f'"Host": "api.localhost:{port}"' in sent
            assert session.timeout.total is None and session.timeout.sock_read is None
            assert not list(session.cookie_jar)
        async with net.json_session(Backend()) as session, session.get(url) as response:
            assert "headers" in await response.json(content_type=None)
            assert session.timeout.total == 20
    finally:
        await runner.cleanup()

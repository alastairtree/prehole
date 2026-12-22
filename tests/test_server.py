"""The rules of the engine, over real sockets."""

from __future__ import annotations

import asyncio
import gzip
import json
import os
import socket
import ssl
import sys

import aiohttp
import pytest
from aiohttp import web
from conftest import echoed

from prehole.auth.base import NoAuth, SignInRequired
from prehole.auth.oauth import ProviderUnavailable
from prehole.engine.events import Bus, EventKind, Verdict
from prehole.engine.server import ProxyServer, ProxyState
from prehole.profile import Profile
from prehole.secrets import Secrets

NONE = {"mode": "none"}


def request_line(method: str, target: str, port: int, *headers: str) -> bytes:
    lines = [f"{method} {target} HTTP/1.1", *headers, "Connection: close"]
    if not any(h.lower().startswith("host:") for h in headers):
        lines.insert(1, f"Host: 127.0.0.1:{port}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


async def raw(port: int, data: bytes, *, host: str = "127.0.0.1") -> bytes:
    """Send bytes as they are, and read until the server closes."""
    reader, writer = await asyncio.open_connection(host, port)
    writer.write(data)
    async with asyncio.timeout(10):
        answer = await reader.read()
    writer.close()
    return answer


def status_of(answer: bytes) -> int:
    return int(answer.split(b" ", 2)[1])


def gzipped(data: object) -> bytes:
    return gzip.compress(json.dumps(data).encode())


async def test_basic_auth_is_required_and_removed(start_proxy, client, backend):
    proxy = await start_proxy()
    for headers in ({}, {"Authorization": "Basic bm9wZTpub3Bl"}, {"Authorization": "Bearer x"}):
        async with client.get(proxy.url + "/a", headers=headers) as response:
            assert response.status == 401
            assert response.headers["WWW-Authenticate"] == 'Basic realm="prehole"'
            assert response.headers["X-Prehole-Error"] == "unauthorized"
            assert "Server" not in response.headers
    assert not backend.seen
    async with client.get(proxy.url + "/a", headers=proxy.auth) as response:
        data = await response.json()
    assert response.status == 200
    assert echoed(data, "Authorization") == []
    first, *_, last = await proxy.done(4)
    assert first.verdict is Verdict.UNAUTHORIZED
    assert last.user == proxy.secrets.local_user
    assert ("Authorization", "Basic ••••") in last.request_headers
    assert proxy.server.stats.total == 4
    assert proxy.server.stats.unauthorized == 3


async def test_header_mode_accepts_bearer_and_keeps_authorization(start_proxy, client):
    proxy = await start_proxy(local_auth={"mode": "header", "header": "X-Key"})
    key = proxy.secrets.local_key
    async with client.get(proxy.url + "/", headers={"X-Key": "nope"}) as response:
        assert response.status == 401
        assert "WWW-Authenticate" not in response.headers
    for value in (key, f"Bearer {key}"):
        headers = {"X-Key": value, "Authorization": "Bearer mine"}
        async with client.get(proxy.url + "/", headers=headers) as response:
            data = await response.json()
        assert echoed(data, "X-Key") == []
        assert echoed(data, "Authorization") == ["Bearer mine"]
    exchange = (await proxy.done(3))[-1]
    assert key not in str(exchange.request_headers)


async def test_an_empty_credential_lets_nobody_in(start_proxy, client):
    proxy = await start_proxy(secrets=Secrets())
    async with client.get(proxy.url + "/", headers={"Authorization": "Basic Og=="}) as response:
        assert response.status == 401


@pytest.mark.parametrize(
    "target",
    [
        "/a?",
        "//a//b/?x=1&&y=%2F",
        "/a%20b;p=1?q=%3f+",
        "/caf%C3%A9?x=%ff",
        "/x|y^{z}?a?b",
        "/trailing/",
    ],
)
async def test_the_target_arrives_byte_for_byte(start_proxy, target):
    seen: list[str] = []

    async def handle(reader, writer):
        seen.append((await reader.readline()).decode())
        writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    proxy = await start_proxy(local_auth=NONE, url=f"http://127.0.0.1:{port}/base")
    answer = await raw(proxy.server.port, request_line("GET", target, proxy.server.port))
    server.close()
    assert status_of(answer) == 204
    assert seen == [f"GET /base{target} HTTP/1.1\r\n"]


@pytest.mark.parametrize(
    "target",
    ["/a/../b", "/a/%2e%2e/b", "/a/%252e%252e/b", "/a%2fb", "/a%5cb", "/a\\b", "/a%00", "*"],
)
async def test_bad_paths_are_refused(start_proxy, backend, target):
    proxy = await start_proxy(local_auth=NONE)
    answer = await raw(proxy.server.port, request_line("GET", target, proxy.server.port))
    assert status_of(answer) == 400
    assert not backend.seen


async def test_an_absolute_target_cannot_change_the_backend(start_proxy, backend):
    proxy = await start_proxy(local_auth=NONE)
    port = proxy.server.port
    # meant for someone else: the backend must get neither what it says nor our credentials
    others = ("evil.example", "localhost:9", "127.0.0.1", "app.localhost:9", f"x@localhost:{port}")
    for other in others:
        answer = await raw(port, request_line("GET", f"http://{other}/a", port))
        assert status_of(answer) == 421, other
    assert not backend.seen
    for ours in (f"127.0.0.1:{port}", f"localhost:{port}", "api.github.localhost"):
        answer = await raw(port, request_line("GET", f"http://{ours}/a?b=1", port))
        assert status_of(answer) == 200, ours
        assert backend.seen[-1]["target"] == "/a?b=1"
    assert echoed(backend.seen[-1], "Host") == [backend.url.removeprefix("http://")]
    await raw(port, request_line("GET", "//evil.example/a", port))
    assert backend.seen[-1]["target"] == "//evil.example/a"


async def test_stopping_https_beside_connections_that_are_closing(start_proxy):
    proxy = await start_proxy(local_auth=NONE, listen={"https": True})
    trust = ssl.create_default_context()
    trust.check_hostname, trust.verify_mode = False, ssl.CERT_NONE
    writers = []
    for _ in range(5):
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.server.port, ssl=trust)
        writer.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        assert (await reader.readline()).startswith(b"HTTP/1.1 200")  # so it is kept, and idle
        writers.append(writer)
    connections = list(proxy.server._web.connections)
    assert len(connections) == 5
    for connection in connections[:3]:
        connection.transport.close()
    connections[0].transport.close()  # now asyncio has let go of it
    await proxy.server.stop()
    assert proxy.server.state is ProxyState.STOPPED and proxy.server._web is None
    for writer in writers:
        writer.transport.abort()


async def test_host_checks(start_proxy, backend):
    proxy = await start_proxy(local_auth=NONE)
    port = proxy.server.port
    for host in ("evil.example", "127.0.0.1.evil.example", "evil.example:80"):
        answer = await raw(port, request_line("GET", "/", port, f"Host: {host}"))
        assert status_of(answer) == 421
    two = request_line("GET", "/", port, "Host: localhost", "Host: evil.example")
    assert status_of(await raw(port, two)) == 400
    assert not backend.seen
    for host in (f"localhost:{port}", f"[::1]:{port}", "LOCALHOST"):
        answer = await raw(port, request_line("GET", "/", port, f"Host: {host}"))
        assert status_of(answer) == 200


async def test_ipv6_loopback_listens_on_the_same_port(start_proxy):
    try:
        socket.create_server(("::1", 0), family=socket.AF_INET6).close()
    except OSError:
        pytest.skip("no IPv6 loopback")
    proxy = await start_proxy(local_auth=NONE)
    port = proxy.server.port
    answer = await raw(port, request_line("GET", "/", port, f"Host: [::1]:{port}"), host="::1")
    assert status_of(answer) == 200


async def test_external_listening_has_no_host_check(start_proxy):
    proxy = await start_proxy(local_auth=NONE, listen={"external": True})
    port = proxy.server.port
    answer = await raw(port, request_line("GET", "/", port, "Host: box.lan"))
    assert status_of(answer) == 200


async def test_other_sites_cannot_use_a_proxy_without_credentials(start_proxy, client, backend):
    proxy = await start_proxy(local_auth=NONE)
    for headers in (
        {"Origin": "https://evil.example"},
        {"Origin": "null"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},
    ):
        async with client.get(proxy.url + "/", headers=headers) as response:
            assert response.status == 403
    assert not backend.seen
    for headers in ({"Origin": proxy.url}, {"Sec-Fetch-Site": "same-origin"}):
        async with client.get(proxy.url + "/", headers=headers) as response:
            assert response.status == 200


async def test_policy(start_proxy, client, backend):
    proxy = await start_proxy(local_auth=NONE, policy={"read_only": True, "deny": ["/private/**"]})
    async with client.post(proxy.url + "/a") as response:
        assert response.status == 403
        assert (await response.json())["error"] == "denied_by_prehole"
    async with client.get(proxy.url + "/PRIVATE/x") as response:
        assert response.status == 403
        assert (await response.json())["rule"] == "/private/**"
    async with client.get(proxy.url + "/", headers={"X-HTTP-Method-Override": "DELETE"}) as r:
        assert r.status == 403
    port = proxy.server.port
    for method in ("TRACE", "CONNECT"):
        target = "example.com:443" if method == "CONNECT" else "/"
        answer = await raw(port, request_line(method, target, port))
        assert status_of(answer) == 403
    assert not backend.seen
    await proxy.done(5)
    assert proxy.server.stats.denied == 5


async def test_headers_are_forwarded_faithfully(start_proxy, backend):
    proxy = await start_proxy(
        local_auth=NONE,
        headers={"set": {"X-Api": "Key {secret:api}"}, "remove": ["X-Gone"]},
        secrets=Secrets(values={"api": "s3cr3t-value"}),
    )
    port = proxy.server.port
    headers = ["X-Gone: 1", "X-Twice: a", "X-Twice: b", "X-Hop: 1", "Keep-Alive: 1"]
    headers += ["Proxy-Authorization: Basic x", "Connection: X-Hop"]
    answer = await raw(port, request_line("GET", "/", port, *headers))
    seen = backend.seen[-1]
    assert echoed(seen, "X-Twice") == ["a", "b"]
    assert echoed(seen, "X-Api") == ["Key s3cr3t-value"]
    assert {name.lower() for name, _ in seen["headers"]} == {"host", "x-twice", "x-api"}
    # the echo of the credential is masked on the way back
    assert b"s3cr3t-value" not in answer
    assert b"[masked by prehole]" in answer
    exchange = (await proxy.done())[0]
    assert b"s3cr3t-value" not in bytes(exchange.response_body.data)


async def test_no_default_headers_are_added(start_proxy, backend):
    proxy = await start_proxy(local_auth=NONE)
    port = proxy.server.port
    await raw(port, request_line("GET", "/", port))
    assert [name.lower() for name, _ in backend.seen[-1]["headers"]] == ["host"]


async def test_an_unresolved_placeholder_is_named(start_proxy, client, backend):
    proxy = await start_proxy(local_auth=NONE, headers={"set": {"X-A": "{env:PREHOLE_NOPE}"}})
    async with client.get(proxy.url + "/") as response:
        assert response.status == 502
        assert response.headers["X-Prehole-Error"] == "unresolved_placeholder"
        assert "{env:PREHOLE_NOPE}" in (await response.json())["message"]
    assert not backend.seen


async def test_query_credentials_are_masked_in_the_capture(start_proxy, client):
    proxy = await start_proxy(local_auth=NONE)
    async with client.get(proxy.url + "/?access_token=abcdefgh&q=1&Signature=zz") as response:
        assert response.status == 200
    exchange = (await proxy.done())[0]
    assert exchange.target == "/?access_token=••••&q=1&Signature=••••"
    assert "abcdefgh" not in exchange.backend_url


@pytest.mark.parametrize("status", [204, 304])
async def test_bodyless_statuses(start_proxy, client, backend, status):
    async def empty(request):
        return web.Response(status=status, headers={"ETag": '"x"'})

    backend.routes["/e"] = empty
    proxy = await start_proxy(local_auth=NONE)
    async with client.get(proxy.url + "/e") as response:
        assert response.status == status
        assert await response.read() == b""
        assert "Transfer-Encoding" not in response.headers
        assert "Content-Type" not in response.headers


async def test_head_and_server_headers(start_proxy, client, backend):
    async def handler(request):
        headers = {"Server": "theirs", "Date": "Thu, 01 Jan 1970 00:00:00 GMT"}
        return web.Response(body=b"abc", headers=headers)

    backend.routes["/s"] = handler
    proxy = await start_proxy(local_auth=NONE)
    async with client.head(proxy.url + "/s") as response:
        assert response.headers["Content-Length"] == "3"
        assert await response.read() == b""
    async with client.get(proxy.url + "/s") as response:
        assert response.headers["Server"] == "theirs"
        assert response.headers["Date"] == "Thu, 01 Jan 1970 00:00:00 GMT"
        assert await response.read() == b"abc"


async def test_redirects_are_passed_back_and_urls_rewritten(start_proxy, client, backend):
    async def redirect(request):
        headers = {
            "Location": f"{backend.url}/v1/next?a=1",
            "Link": f"<{backend.url}/v1/p2>; rel=next",
        }
        return web.Response(status=302, headers=headers)

    async def links(request):
        escaped = backend.url.replace("/", "\\/")
        text = f'{{"a": "{backend.url}/v1/x", "b": "{escaped}\\/v1", "c": "{backend.url}/v10"}}'
        return web.Response(body=text.encode(), content_type="application/json")

    backend.routes["/v1/go"] = redirect
    backend.routes["/v1/links"] = links
    proxy = await start_proxy(local_auth=NONE, url=backend.url + "/v1")
    local = f"http://localhost:{proxy.server.port}"
    async with client.get(local + "/go", allow_redirects=False) as response:
        assert response.status == 302
        assert response.headers["Location"] == f"{local}/next?a=1"
        assert response.headers["Link"] == f"<{local}/p2>; rel=next"
    async with client.get(local + "/links") as response:
        text = await response.text()
    assert json.loads(text) == {"a": f"{local}/x", "b": local, "c": f"{backend.url}/v10"}


async def test_compressed_bodies(start_proxy, client, backend):
    accepted = []

    async def packed(request):
        accepted.append(request.headers.get("Accept-Encoding"))
        return web.Response(
            body=gzipped({"next": f"{backend.url}/n"}),
            headers={"Content-Encoding": "gzip", "Content-Type": request.query["kind"]},
        )

    backend.routes["/z"] = packed
    proxy = await start_proxy(local_auth=NONE)
    headers = {"Accept-Encoding": "gzip, br, zstd"}
    async with client.get(proxy.url + "/z?kind=application/json", headers=headers) as response:
        assert "Content-Encoding" not in response.headers
        assert await response.json() == {"next": f"{proxy.url}/n"}
    # anything that need not change stays as it was
    async with client.get(proxy.url + "/z?kind=image/png", headers=headers) as response:
        assert response.headers["Content-Encoding"] == "gzip"
        assert backend.url in gzip.decompress(await response.read()).decode()
    assert accepted == ["gzip", "gzip"]


async def test_a_compressed_bomb_is_decoded_in_pieces(start_proxy, client, backend):
    size = 64 * 1024 * 1024

    async def bomb(request):
        body = gzip.compress(b" " * size, 9)
        headers = {"Content-Encoding": "gzip", "Content-Type": "application/json"}
        return web.Response(body=body, headers=headers)

    backend.routes["/bomb"] = bomb
    proxy = await start_proxy(local_auth=NONE)
    received = 0
    async with client.get(proxy.url + "/bomb") as response:
        async for chunk in response.content.iter_any():
            received += len(chunk)
    assert received == size


async def test_the_request_body_is_passed_as_it_is(start_proxy, client):
    proxy = await start_proxy(local_auth=NONE)
    packed = gzip.compress(b"hello")
    headers = {"Content-Encoding": "gzip"}
    async with client.post(proxy.url + "/", data=packed, headers=headers) as response:
        data = await response.json()
    assert data["body"].encode("latin-1") == packed
    assert echoed(data, "Content-Length") == [str(len(packed))]
    assert echoed(data, "Content-Type") == ["application/octet-stream"]  # the client's own

    async def chunks():
        yield b"one"
        yield b"two"

    async with client.post(proxy.url + "/", data=chunks()) as response:
        data = await response.json()
    assert data["body"] == "onetwo"
    assert echoed(data, "Transfer-Encoding") == ["chunked"]


async def test_large_bodies_are_streamed_both_ways(start_proxy, client, backend):
    async def mirror(request):
        response = web.StreamResponse()
        await response.prepare(request)
        async for chunk in request.content.iter_any():
            await response.write(chunk)
        return response

    backend.routes["/m"] = mirror
    proxy = await start_proxy(local_auth=NONE, logging={"bodies": True, "max_mb": 1})
    captured = []
    proxy.server.bus.subscribe(
        lambda e: (
            e.kind is EventKind.FINISHED and captured.append(len(e.exchange.response_body.data))
        )
    )
    payload = os.urandom(3 * 1024 * 1024)
    async with client.post(proxy.url + "/m", data=payload) as response:
        assert await response.read() == payload
    exchange = (await proxy.done())[0]
    assert exchange.request_body.size == len(payload)
    assert captured == [1024 * 1024 // 4]  # what the logs got
    assert len(exchange.response_body.data) == 64 * 1024  # what the history keeps
    assert exchange.response_body.truncated


async def test_expect_100_continue(start_proxy, backend):
    proxy = await start_proxy(local_auth=NONE, policy={"deny": ["/no"]})
    port = proxy.server.port
    head = "POST {} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n"
    head += "Expect: 100-continue\r\nConnection: close\r\n\r\n"
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(head.format("/yes").encode())
    async with asyncio.timeout(5):
        assert await reader.readuntil(b"\r\n\r\n") == b"HTTP/1.1 100 Continue\r\n\r\n"
        writer.write(b"hello")
        assert status_of(await reader.read()) == 200
    writer.close()
    assert backend.seen[-1]["body"] == "hello"
    # refused: the answer comes without the body having been asked for
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(head.format("/no").encode())
    async with asyncio.timeout(5):
        assert status_of(await reader.readuntil(b"\r\n\r\n")) == 403
    writer.close()


async def test_a_backend_may_answer_before_the_upload_ends(start_proxy, backend):
    async def early(request):
        return web.Response(status=413, text="too big")

    backend.routes["/big"] = early
    proxy = await start_proxy(local_auth=NONE)
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy.server.port)
    writer.write(b"POST /big HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10000000\r\n\r\n")
    writer.write(b"x" * 1000)
    async with asyncio.timeout(5):
        head = await reader.readuntil(b"too big")
    assert status_of(head) == 413
    writer.close()
    await proxy.done()


async def test_a_client_that_leaves_cancels_the_backend_request(start_proxy, client, backend):
    cancelled = asyncio.Event()

    async def stream(request):
        response = web.StreamResponse()
        await response.prepare(request)
        try:
            while True:
                await response.write(b"data: x\n\n")
                await asyncio.sleep(0.01)
        finally:
            cancelled.set()

    backend.routes["/sse"] = stream
    proxy = await start_proxy(local_auth=NONE)
    response = await client.get(proxy.url + "/sse")
    assert await response.content.readany()
    response.close()
    exchange = (await proxy.done())[0]
    assert exchange.note == "client disconnected"
    assert proxy.server.active == {}
    async with asyncio.timeout(5):
        await cancelled.wait()


async def test_a_client_that_leaves_while_the_backend_thinks(start_proxy, backend):
    arrived = asyncio.Event()

    async def silent(request):
        arrived.set()
        await asyncio.sleep(1)
        return web.Response()

    backend.routes["/slow"] = silent
    proxy = await start_proxy(local_auth=NONE)
    _, writer = await asyncio.open_connection("127.0.0.1", proxy.server.port)
    writer.write(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
    async with asyncio.timeout(5):
        await arrived.wait()
    writer.close()
    exchange = (await proxy.done())[0]
    assert (exchange.status, exchange.note) == (None, "client disconnected")


@pytest.mark.parametrize("version", ["1.1", "1.0"])
async def test_a_backend_dying_midway_does_not_look_finished(start_proxy, version):
    async def handle(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    proxy = await start_proxy(local_auth=NONE, url=f"http://127.0.0.1:{port}")
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy.server.port)
    writer.write(f"GET / HTTP/{version}\r\nHost: localhost\r\n\r\n".encode())
    answer = b""
    reset = False
    async with asyncio.timeout(5):
        try:
            while data := await reader.read(65536):
                answer += data
        except ConnectionResetError:
            reset = True
    writer.close()
    server.close()
    assert not answer.endswith(b"0\r\n\r\n")
    # asyncio on Windows shuts a socket down before it closes it, so no reset can be sent there:
    # an HTTP/1.0 client cannot tell, and the exchange below is all there is to see
    assert version == "1.1" or reset or sys.platform == "win32"
    exchange = (await proxy.done())[0]
    assert exchange.verdict is Verdict.ERROR


async def test_unreachable_backend(start_proxy, client):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proxy = await start_proxy(local_auth=NONE, url=f"http://127.0.0.1:{port}")
    async with client.get(proxy.url + "/") as response:
        assert response.status == 502
        assert response.headers["X-Prehole-Error"] == "backend_unreachable"
    exchange = (await proxy.done())[0]
    assert (exchange.status, exchange.verdict) == (502, Verdict.ERROR)
    assert proxy.server.stats.errors == 1


async def test_connect_timeout(start_proxy, client):
    # a listener that never accepts: TLS never completes
    with socket.create_server(("127.0.0.1", 0)) as sock:
        url = f"https://127.0.0.1:{sock.getsockname()[1]}"
        proxy = await start_proxy(local_auth=NONE, url=url, backend={"connect_timeout": 0.2})
        async with client.get(proxy.url + "/") as response:
            assert response.status == 504
            assert response.headers["X-Prehole-Error"] == "backend_timeout"


async def test_cookies(start_proxy, client, backend):
    async def cookie(request):
        response = web.Response()
        response.headers.add("Set-Cookie", "a=1; Domain=example.com; Secure; HttpOnly")
        response.headers.add("Set-Cookie", "b=2; Path=/")
        return response

    backend.routes["/c"] = cookie
    proxy = await start_proxy(local_auth=NONE)
    async with client.get(proxy.url + "/c") as response:
        assert response.headers.getall("Set-Cookie") == ["a=1; HttpOnly", "b=2; Path=/"]
    exchange = (await proxy.done())[0]
    assert ("Set-Cookie", "••••") in exchange.response_headers
    signing = await start_proxy(
        local_auth=NONE,
        headers={"set": {"X-K": "{secret:k}"}},
        secrets=Secrets(values={"k": "abcdefghij"}),
    )
    async with client.get(signing.url + "/c") as response:
        assert "Set-Cookie" not in response.headers


class Tokens(NoAuth):
    """Hands out token 1, and token 2 once told the first was rejected."""

    def __init__(self, retry: bool = True) -> None:
        self.number = 1
        self.retry = retry
        self.rejections = 0

    async def headers(self):
        return {"Authorization": f"Bearer token-number-{self.number}"}

    async def rejected(self, used):
        assert used == {"Authorization": f"Bearer token-number-{self.number}"}
        self.rejections += 1
        if self.retry:
            self.number += 1
        return self.retry

    def credentials(self):
        return [f"token-number-{self.number}"]


def picky(backend):
    bodies = []

    async def handler(request):
        bodies.append(await request.read())
        if request.headers["Authorization"].endswith("-1"):
            return web.Response(status=401, text="expired")
        return web.Response(text=request.headers["Authorization"])

    backend.routes["/t"] = handler
    return bodies


@pytest.mark.parametrize("size", [0, 10, 700_000])
async def test_a_rejected_token_is_refreshed_and_the_request_sent_again(
    start_proxy, client, backend, size
):
    bodies = picky(backend)
    proxy = await start_proxy(Tokens(), local_auth=NONE)
    async with client.post(proxy.url + "/t", data=b"x" * size) as response:
        assert response.status == 200
        assert await response.text() == "[masked by prehole]"
    assert [len(b) for b in bodies] == [size, size]
    exchange = (await proxy.done())[0]
    assert exchange.retried
    assert "token-number" not in str(exchange)


async def test_after_a_retry_the_token_that_was_refused_is_masked_too(start_proxy, client, backend):
    async def handler(request):
        if request.headers["Authorization"].endswith("-1"):
            return web.Response(status=401)
        return web.Response(text="was token-number-1, is token-number-2")

    backend.routes["/t"] = handler
    proxy = await start_proxy(Tokens(), local_auth=NONE)
    async with client.get(proxy.url + "/t") as response:
        assert await response.text() == "was [masked by prehole], is [masked by prehole]"


async def test_a_long_body_is_not_sent_again(start_proxy, client, backend):
    bodies = picky(backend)
    proxy = await start_proxy(Tokens(), local_auth=NONE)

    async def chunks():
        for _ in range(3):
            yield b"x" * 600_000

    for data in (b"x" * 2_000_000, chunks()):
        async with client.post(proxy.url + "/t", data=data) as response:
            assert response.status == 401
            assert await response.text() == "expired"
        proxy.server.authenticator.number = 1
    assert len(bodies) == 2


async def test_no_retry_when_the_authenticator_says_no(start_proxy, client, backend):
    bodies = picky(backend)
    authenticator = Tokens(retry=False)
    proxy = await start_proxy(authenticator, local_auth=NONE)
    async with client.get(proxy.url + "/t") as response:
        assert response.status == 401
        assert "X-Prehole-Error" not in response.headers
    assert (len(bodies), authenticator.rejections) == (1, 1)


async def test_sign_in_required(start_proxy, client, backend):
    class SignedOut(NoAuth):
        async def headers(self):
            raise SignInRequired("no token")

    proxy = await start_proxy(SignedOut(), local_auth=NONE)
    async with client.get(proxy.url + "/") as response:
        assert response.status == 511
        assert "prehole login p0" in (await response.json())["message"]
    exchange = (await proxy.done())[0]
    assert exchange.verdict is Verdict.SIGN_IN
    assert not backend.seen


async def test_an_unavailable_provider_is_a_502(start_proxy, client, backend):
    class Down(NoAuth):
        async def headers(self):
            raise ProviderUnavailable("no answer from the provider")

    proxy = await start_proxy(Down(), local_auth=NONE)
    async with client.get(proxy.url + "/") as response:
        assert response.status == 502
        assert response.headers["X-Prehole-Error"] == "provider_unavailable"
    assert not backend.seen


async def test_a_busy_port_is_an_error_of_that_proxy_only(start_proxy, home):
    proxy = await start_proxy()
    profile = Profile(url="http://127.0.0.1:1", listen={"port": proxy.server.port})
    other = ProxyServer("other", profile, Secrets.generate(), home, Bus())
    await other.start()
    assert other.state is ProxyState.ERROR
    assert other.error == f"port {proxy.server.port} is already in use"
    await other.stop()
    assert other.state is ProxyState.STOPPED
    # another process that says it serves this profile on this port is named
    run = {"pid": os.getppid(), "url": f"http://127.0.0.1:{proxy.server.port}"}
    home.run_file("other").write_text(json.dumps(run))
    await other.start()
    assert other.error == f"already running in another prehole (pid {os.getppid()})"


async def test_a_bad_certificate_is_an_error(home):
    profile = Profile(url="http://127.0.0.1:1", listen={"https": True, "cert": "missing"})
    server = ProxyServer("x", profile, Secrets.generate(), home, Bus())
    await server.start()
    assert server.state is ProxyState.ERROR
    assert "missing" in server.error


async def test_a_bad_ca_file_is_an_error(home):
    profile = Profile(url="https://127.0.0.1:1", backend={"ca_file": "/no/such.pem"})
    server = ProxyServer("x", profile, Secrets.generate(), home, Bus())
    await server.start()
    assert server.state is ProxyState.ERROR
    assert "ca_file" in server.error


async def test_https_listener(start_proxy, client, home):
    proxy = await start_proxy(local_auth=NONE, listen={"https": True})
    assert proxy.url.startswith("https://127.0.0.1:")
    context = ssl.create_default_context(cafile=home.certs / "prehole.pem")
    async with client.get(proxy.url + "/", ssl=context) as response:
        assert response.status == 200


async def test_run_file_and_stop_cuts_running_exchanges(start_proxy, client, backend, home):
    async def forever(request):
        response = web.StreamResponse()
        await response.prepare(request)
        await response.write(b"start")
        await asyncio.sleep(2)
        return response

    backend.routes["/f"] = forever
    proxy = await start_proxy(local_auth=NONE)
    run = json.loads(home.run_file("p0").read_text())
    assert (run["pid"], run["url"]) == (os.getpid(), proxy.url)
    response = await client.get(proxy.url + "/f")
    assert await response.content.readany() == b"start"
    async with client.get(proxy.url + "/") as idle:
        await idle.read()
    async with asyncio.timeout(5):
        await proxy.server.stop()
    assert proxy.server.state is ProxyState.STOPPED
    assert not home.run_file("p0").exists()
    with pytest.raises(aiohttp.ClientPayloadError):
        await response.content.read()
    response.close()
    assert proxy.finished()[-1].note == "proxy stopped"
    with pytest.raises(OSError):
        await asyncio.open_connection("127.0.0.1", proxy.server.port)


async def test_reconfigure(start_proxy, client):
    proxy = await start_proxy(local_auth=NONE)
    server = proxy.server
    changed = server.profile.model_copy(deep=True)
    changed.policy.deny = ["/no"]
    assert server.reconfigure(changed, server.secrets) is False
    async with client.get(proxy.url + "/no") as response:
        assert response.status == 403
    moved = changed.model_copy(update={"url": "http://127.0.0.1:1"})
    assert server.reconfigure(moved, server.secrets) is True
    assert EventKind.PROXY in [event.kind for event in proxy.events]


def test_client_env(home):
    profile = Profile(
        url="http://example.invalid",
        listen={"port": 7740},
        client={"env": {"API": "{url}/api", "CRED": "{user}:{password}", "J": '{"a": 1}'}},
    )
    secrets = Secrets(local_user="u", local_password="p", local_key="k")
    server = ProxyServer("x", profile, secrets, home, Bus())
    assert server.client_env() == {
        "API": "http://127.0.0.1:7740/api",
        "CRED": "u:p",
        "J": '{"a": 1}',
        "PREHOLE_URL": "http://127.0.0.1:7740",
        "PREHOLE_USER": "u",
        "PREHOLE_PASSWORD": "p",
    }
    profile.local_auth.mode = "header"
    assert server.client_env()["PREHOLE_KEY"] == "k"


def test_client_variables_come_apart(home):
    profile = Profile(
        url="http://example.invalid",
        listen={"port": 7740},
        recipe="github",
        client={"env": {"MINE": "{host}"}, "exec_env": {"ALSO": "{url}"}},
    )
    secrets = Secrets(local_user="u", local_password="p", local_key="k")
    server = ProxyServer("x", profile, secrets, home, Bus())
    parts = server.client_vars("host.docker.internal")
    there = "http://host.docker.internal:7740"
    assert parts.tool == {
        "GITHUB_API_URL": there,
        "GITHUB_TOKEN": "k",
        "GH_ENTERPRISE_TOKEN": "k",
        "MINE": "host.docker.internal",
    }
    assert parts.general == {"PREHOLE_URL": there, "PREHOLE_USER": "u", "PREHOLE_PASSWORD": "p"}
    assert parts.exec_only["HTTP_PROXY"] == parts.exec_only["ALSO"] == there
    assert parts.shell == {**parts.tool, **parts.general}
    assert server.client_vars("::1").general["PREHOLE_URL"] == "http://[::1]:7740"


@pytest.mark.parametrize("scheme", ["token", "Bearer", "BEARER"])
async def test_a_key_after_a_scheme_word(start_proxy, client, backend, scheme):
    proxy = await start_proxy(local_auth={"mode": "header", "header": "Authorization"})
    sent = {"Authorization": f"{scheme} {proxy.secrets.local_key}"}
    async with client.get(proxy.url + "/a", headers=sent) as response:
        assert response.status == 200
        assert echoed(await response.json(), "Authorization") == []
    for wrong in (f"{scheme} nope", f"Digest {proxy.secrets.local_key}"):
        async with client.get(proxy.url + "/a", headers={"Authorization": wrong}) as response:
            assert response.status == 401


@pytest.mark.parametrize(
    ("host", "open_proxy", "with_key"),
    [
        ("api.github.localhost", 200, 200),
        ("a.b.localhost:99", 200, 200),
        # a container reaching its host: their DNS is not ours, so only where a key is asked for
        ("host.docker.internal", 421, 200),
        ("gateway.docker.internal:1", 421, 200),
        ("host.containers.internal", 421, 200),
        ("localhost.evil.example", 421, 421),
        ("evil.localhost.example", 421, 421),
        ("evillocalhost", 421, 421),
        ("x/.localhost", 421, 421),
        (".localhost", 421, 421),
        ("docker.internal", 421, 421),
    ],
)
async def test_names_that_mean_this_machine(start_proxy, backend, host, open_proxy, with_key):
    none = await start_proxy(local_auth=NONE)
    answer = await raw(none.server.port, request_line("GET", "/", 0, f"Host: {host}"))
    assert status_of(answer) == open_proxy
    keyed = await start_proxy(local_auth={"mode": "header"})
    line = request_line("GET", "/", 0, f"Host: {host}", f"X-API-Key: {keyed.secrets.local_key}")
    assert status_of(await raw(keyed.server.port, line)) == with_key


async def test_a_tool_that_uses_prehole_as_its_http_proxy(start_proxy, backend):
    proxy = await start_proxy(local_auth=NONE, policy={"deny": ["/no"]})
    port = proxy.server.port

    async def ask(target: str, *headers: str) -> int:
        line = request_line("GET", target, port, "Host: api.github.localhost", *headers)
        return status_of(await raw(port, line))

    assert await ask("http://api.github.localhost/a/b?c=1") == 200
    assert backend.seen[-1]["target"] == "/a/b?c=1"
    exchange = (await proxy.done())[-1]
    assert exchange.target == "/a/b?c=1"  # so rules can be made from the traffic
    assert await ask("http://api.github.localhost/no") == 403
    # the name is this proxy's own, and no page of another may use it
    assert await ask("/a", f"Origin: http://api.github.localhost:{port + 1}") == 403
    assert await ask("/a", "Origin: http://api.github.localhost") == 200


async def test_urls_in_answers_stay_on_the_name_the_tool_used(start_proxy, backend):
    async def linked(request: web.Request) -> web.Response:
        return web.json_response(
            {"url": f"{backend.url}/next"}, headers={"Link": f'<{backend.url}/p2>; rel="next"'}
        )

    backend.routes["/a"] = linked
    proxy = await start_proxy(local_auth=NONE)
    line = request_line("GET", "/a", 0, "Host: api.github.localhost")
    answer = await raw(proxy.server.port, line)
    assert b'"url": "http://api.github.localhost/next"' in answer
    assert b"<http://api.github.localhost/p2>" in answer


async def test_a_socks_proxy_in_the_environment_is_explained(start_proxy, client, monkeypatch):
    for name in ("no_proxy", "NO_PROXY", "all_proxy", "http_proxy", "HTTP_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:1")
    proxy = await start_proxy(url="http://backend.example.test", local_auth=NONE)
    async with client.get(proxy.url + "/x") as response:
        assert response.status == 502
        assert "SOCKS" in (await response.json())["message"]

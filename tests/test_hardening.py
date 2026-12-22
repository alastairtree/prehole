"""Ways a backend, a browser or a client might get round the proxy's promises."""

from __future__ import annotations

import asyncio
import gzip
import json

import pytest
from aiohttp import WSMsgType, web
from conftest import echoed

from prehole.engine.events import Exchange
from prehole.engine.exchange import Retention
from prehole.secrets import Secrets

NONE = {"mode": "none"}
TOKEN = "sk-live-ABCDEFGH+ijkl/mnop=="
SIGNING = {"headers": {"set": {"Authorization": "Bearer {secret:T}"}}}


@pytest.fixture
async def signed(start_proxy):
    """A proxy that signs requests with TOKEN."""

    async def start(**profile):
        profile.setdefault("local_auth", NONE)
        return await start_proxy(secrets=Secrets(values={"T": TOKEN}), **SIGNING, **profile)

    return start


@pytest.fixture
async def raw_backend():
    """A backend that answers with exactly the bytes given."""
    servers = []

    async def start(reply: bytes) -> tuple[str, list[bytes]]:
        seen: list[bytes] = []

        async def handle(reader, writer):
            seen.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(reply)
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        servers.append(server)
        return f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}", seen

    yield start
    for server in servers:
        server.close()


async def exchange_bytes(port: int, request: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(request)
    async with asyncio.timeout(10):
        answer = await reader.read()
    writer.close()
    return answer


def get(path: str = "/", *headers: str) -> bytes:
    lines = [f"GET {path} HTTP/1.1", "Host: localhost", *headers, "Connection: close"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def reply(head: str, body: bytes = b"", status: str = "200 OK") -> bytes:
    text = f"HTTP/1.1 {status}\r\n{head}Content-Length: {len(body)}\r\n\r\n"
    return text.encode("latin-1") + body


@pytest.mark.parametrize(
    ("head", "body"),
    [
        ("", f"A: {TOKEN}".encode()),
        ("Content-Type: application/octet-stream\r\n", f"A: {TOKEN}".encode()),
        ("Content-Encoding: identity, gzip\r\n", gzip.compress(TOKEN.encode())),
        ("Content-Encoding: gzip, gzip\r\n", gzip.compress(gzip.compress(TOKEN.encode()))),
    ],
    ids=["no type", "octet", "list", "twice"],
)
async def test_bodies_of_any_type_are_masked(signed, raw_backend, client, head, body):
    url, _ = await raw_backend(reply(head, body))
    proxy = await signed(url=url)
    async with client.get(proxy.url + "/") as response:
        text = await response.read()
    assert TOKEN.encode() not in text
    assert b"[masked by prehole]" in text


async def test_an_unknown_encoding_passes_untouched(signed, raw_backend, client):
    url, _ = await raw_backend(reply("Content-Encoding: br\r\n", b"not really brotli"))
    proxy = await signed(url=url)
    async with client.get(proxy.url + "/") as response:
        assert response.headers["Content-Encoding"] == "br"
        assert await response.read() == b"not really brotli"


async def test_the_reason_phrase_is_masked(signed, raw_backend):
    url, _ = await raw_backend(reply("", status=f"401 bad {TOKEN}"))
    proxy = await signed(url=url)
    answer = await exchange_bytes(proxy.server.port, get())
    assert TOKEN.encode() not in answer
    exchange = (await proxy.done())[0]
    assert TOKEN not in exchange.reason


async def test_a_compressed_capture_cannot_hide_a_credential(signed, raw_backend, client):
    body = gzip.compress(f"x {TOKEN}".encode())
    url, _ = await raw_backend(reply("Content-Encoding: gzip\r\n", body))
    proxy = await signed(url=url, backend={"mask_credentials": False, "rewrite_urls": False})
    async with client.get(proxy.url + "/") as response:
        assert response.headers["Content-Encoding"] == "gzip"
        assert await response.read() == body
    exchange = (await proxy.done())[0]
    assert TOKEN.encode() not in exchange.response_body.data
    assert exchange.response_body.data.startswith(b"x ")
    assert "content-encoding" not in [n.lower() for n, _ in exchange.response_headers]
    assert exchange.response_body.size == len(body)


async def test_websocket_messages_from_the_backend_are_masked(signed, backend, client):
    async def handler(request):
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.send_str(json.dumps(dict(request.headers)))
        await ws.send_bytes(request.headers["Authorization"].encode())
        await ws.close()
        return ws

    backend.routes["/ws"] = handler
    proxy = await signed()
    ws = await client.ws_connect(proxy.url + "/ws")
    text, data = await ws.receive(), await ws.receive()
    assert TOKEN not in text.data
    assert TOKEN.encode() not in data.data
    await ws.close()


async def test_a_transformed_body_loses_what_described_the_bytes(start_proxy, backend, client):
    seen = []

    async def handler(request):
        seen.append(dict(request.headers))
        headers = {"ETag": '"v1"', "Accept-Ranges": "bytes", "Content-MD5": "x", "Digest": "y"}
        headers |= {"Content-Digest": "a", "Repr-Digest": "b"}
        return web.Response(body=b"{}", content_type="application/json", headers=headers)

    backend.routes["/e"] = handler
    proxy = await start_proxy(local_auth=NONE)
    async with client.get(proxy.url + "/e") as response:
        assert response.headers["ETag"] == 'W/"v1"'
        for name in ("Accept-Ranges", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest"):
            assert name not in response.headers
    conditions = {"If-None-Match": 'W/"v1", W/"v2"', "If-Match": 'W/"v1"'}
    async with client.get(proxy.url + "/e", headers=conditions) as response:
        await response.read()
    assert seen[-1]["If-None-Match"] == '"v1", "v2"'
    assert seen[-1]["If-Match"] == '"v1"'


@pytest.mark.parametrize(
    ("kind", "status"), [("application/json", 200), ("application/octet-stream", 206)]
)
async def test_ranges(start_proxy, backend, client, kind, status):
    async def handler(request):
        if "Range" in request.headers:
            headers = {"Content-Range": "bytes 2-3/4"}
            return web.Response(status=206, body=b"cd", content_type=kind, headers=headers)
        return web.Response(body=b"abcd", content_type=kind)

    backend.routes["/r"] = handler
    proxy = await start_proxy(local_auth=NONE)
    async with client.get(proxy.url + "/r", headers={"Range": "bytes=2-"}) as response:
        assert response.status == status
        assert await response.read() == (b"abcd" if status == 200 else b"cd")


@pytest.mark.parametrize("mode", ["basic", "header", "none"])
async def test_other_sites_in_each_mode(start_proxy, client, mode):
    proxy = await start_proxy(local_auth={"mode": mode})
    headers = dict(proxy.auth) if mode == "basic" else {"X-API-Key": proxy.secrets.local_key}
    for site in ("cross-site", "same-site"):
        async with client.get(proxy.url, headers={**headers, "Sec-Fetch-Site": site}) as response:
            assert response.status == (200 if mode == "header" else 403)
    # some clients that are not browsers send an Origin
    if mode == "basic":
        async with client.get(proxy.url, headers={**headers, "Origin": "http://x"}) as response:
            assert response.status == 200
        # on plain http to another name a browser says no more than this
        here = f"host.docker.internal:{proxy.server.port}"
        for origin, status in (("http://x", 403), (f"http://{here}", 200)):
            sent = {**headers, "Host": here, "Origin": origin}
            async with client.get(proxy.url, headers=sent) as response:
                assert response.status == status


async def test_header_bytes_that_are_not_utf8_pass_unchanged(start_proxy, raw_backend):
    url, seen = await raw_backend(reply("X-A: caf\xe9\r\n", status="200 caf\xe9"))
    proxy = await start_proxy(local_auth=NONE, url=url)
    answer = await exchange_bytes(proxy.server.port, get("/", "X-Name: ren\xe9"))
    assert b"X-Name: ren\xe9\r\n" in seen[0]
    assert b"X-A: caf\xe9\r\n" in answer
    assert answer.startswith(b"HTTP/1.1 200 caf\xe9\r\n")
    exchange = (await proxy.done())[0]
    json.dumps([exchange.request_headers, exchange.reason]).encode()
    assert ("X-A", "caf�") in exchange.response_headers


@pytest.mark.parametrize(
    "head",
    ["X-B: a\x01b\r\n", "Transfer-Encoding: gzip, chunked\r\n"],
    ids=["control", "encoding"],
)
async def test_an_unfit_response_head_is_a_502(start_proxy, raw_backend, head):
    url, _ = await raw_backend(f"HTTP/1.1 200 OK\r\n{head}\r\n0\r\n\r\n".encode())
    proxy = await start_proxy(local_auth=NONE, url=url)
    answer = await exchange_bytes(proxy.server.port, get())
    assert answer.startswith(b"HTTP/1.1 502")
    assert b"X-Prehole-Error:" in answer


async def test_an_unfit_request_is_refused(start_proxy, backend):
    proxy = await start_proxy(local_auth=NONE)
    encoded = b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
    answer = await exchange_bytes(proxy.server.port, encoded + b"0\r\n\r\n")
    assert answer.startswith(b"HTTP/1.1 400")
    for bad in (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", b"nonsense\r\n\r\n"):
        answer = await exchange_bytes(proxy.server.port, bad)
        assert answer.startswith(b"HTTP/1.")
        assert b"X-Prehole-Error: bad_request" in answer
        assert b"aiohttp" not in answer.lower()
    assert not backend.seen


async def test_reroute_header_never_arrives(start_proxy, client, backend):
    proxy = await start_proxy(local_auth=NONE, policy={"read_only": True})
    async with client.get(proxy.url, headers={"X_HTTP_Method_Override": "DELETE"}) as response:
        assert response.status == 403
    async with client.get(proxy.url) as response:
        assert echoed(await response.json(), "X_HTTP_Method_Override") == []


def test_retention_replaces_bodies_and_keeps_within_bounds():
    kept = Retention(each=10, total=30)
    exchanges = [Exchange(profile="x", method="GET", target="/") for _ in range(4)]
    for exchange in exchanges:
        exchange.response_body.feed(b"y" * 100)
    whole = exchanges[0].response_body.data
    for exchange in exchanges:
        kept.keep(exchange)
    assert len(whole) == 100  # the logs' own reference is not cut
    assert [len(e.response_body.data) for e in exchanges] == [0, 10, 10, 10]
    assert exchanges[0].response_body.size == 100
    assert kept.held == 30


@pytest.fixture
def open_socket(backend, client):
    async def echo(request):
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for message in ws:
            await ws.send_str(message.data)
        return ws

    backend.routes["/ws"] = echo
    backend.routes["/other"] = echo

    async def connect(proxy, path="/ws", **options):
        ws = await client.ws_connect(proxy.url + path, **options)
        await ws.send_str("hi")
        assert (await ws.receive()).data == "hi"
        return ws

    return connect


async def closed_with(ws) -> int:
    async with asyncio.timeout(5):
        message = await ws.receive()
    assert message.type is WSMsgType.CLOSE
    return message.data


async def test_a_new_policy_closes_the_sockets_it_refuses(start_proxy, open_socket):
    proxy = await start_proxy(local_auth=NONE)
    refused, kept = await open_socket(proxy), await open_socket(proxy, "/other")
    profile = proxy.server.profile.model_copy(deep=True)
    profile.policy.deny = ["GET /ws"]
    proxy.server.reconfigure(profile, proxy.secrets)
    assert await closed_with(refused) == 1008
    await kept.send_str("still")
    assert (await kept.receive()).data == "still"
    await kept.close()


async def test_new_local_credentials_close_open_sockets(start_proxy, open_socket, client):
    proxy = await start_proxy(local_auth={"mode": "basic", "websocket_message": True})
    by_header = await open_socket(proxy, headers=proxy.auth)
    by_message = await client.ws_connect(proxy.url + "/other")
    token = f"{proxy.secrets.local_user}:{proxy.secrets.local_password}"
    await by_message.send_json({"type": "auth", "token": token})
    await by_message.receive()
    changed = proxy.secrets.model_copy(update={"local_password": "another-password"})
    proxy.server.reconfigure(proxy.server.profile, changed)
    assert await closed_with(by_header) == 1008
    assert await closed_with(by_message) == 1008

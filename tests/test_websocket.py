"""Websockets through a proxy."""

from __future__ import annotations

import asyncio

import aiohttp
import pytest
from aiohttp import WSMsgType, web

from prehole.auth.base import NoAuth
from prehole.engine import websocket as relay
from prehole.engine.events import Verdict

MESSAGE_AUTH = {"mode": "basic", "websocket_message": True}


@pytest.fixture
def sockets(backend):
    """An echoing websocket at /ws; returns what it saw."""
    seen: dict = {"messages": [], "closed": asyncio.Event()}

    async def handler(request):
        ws = web.WebSocketResponse(protocols=["prefect", "other"])
        await ws.prepare(request)
        seen["headers"] = request.headers
        async for message in ws:
            seen["messages"].append(message.data)
            if message.data == "close":
                await ws.close(code=4001, message=b"bye now")
            elif message.data == "die":
                request.transport.abort()
            elif message.type is WSMsgType.TEXT:
                await ws.send_str("echo " + message.data)
            else:
                await ws.send_bytes(message.data)
        seen["close_code"] = ws.close_code
        seen["closed"].set()
        return ws

    backend.routes["/ws"] = handler
    return seen


async def test_messages_subprotocol_and_close_from_the_backend(start_proxy, client, sockets):
    proxy = await start_proxy()
    ws = await client.ws_connect(proxy.url + "/ws", headers=proxy.auth, protocols=["prefect"])
    assert ws.protocol == "prefect"
    await ws.send_str("hi")
    assert (await ws.receive()).data == "echo hi"
    await ws.send_bytes(b"\x00\x01")
    assert (await ws.receive()).data == b"\x00\x01"
    await ws.send_str("close")
    message = await ws.receive()
    assert (message.type, message.data, message.extra) == (WSMsgType.CLOSE, 4001, "bye now")
    assert "Authorization" not in sockets["headers"]
    exchange = (await proxy.done())[0]
    assert (exchange.method, exchange.status) == ("WS", 101)
    assert (exchange.messages_in, exchange.messages_out) == (3, 2)
    assert b"echo hi" in exchange.response_body.data


async def test_close_from_the_client_reaches_the_backend(start_proxy, client, sockets):
    proxy = await start_proxy()
    ws = await client.ws_connect(proxy.url + "/ws", headers=proxy.auth)
    await ws.close(code=4002, message=b"done")
    async with asyncio.timeout(5):
        await sockets["closed"].wait()
    assert sockets["close_code"] == 4002
    await proxy.done()


async def test_a_dying_backend_cuts_the_client(start_proxy, client, sockets):
    proxy = await start_proxy()
    ws = await client.ws_connect(proxy.url + "/ws", headers=proxy.auth)
    await ws.send_str("die")
    async with asyncio.timeout(5):
        message = await ws.receive()
    assert message.type in (WSMsgType.CLOSED, WSMsgType.ERROR)
    assert ws.close_code != 1000
    ws._response.close()  # aiohttp leaves a lost connection's response open
    exchange = (await proxy.done())[0]
    assert exchange.verdict is Verdict.ERROR


async def test_credentials_are_required(start_proxy, client, sockets):
    proxy = await start_proxy()
    with pytest.raises(aiohttp.WSServerHandshakeError) as error:
        await client.ws_connect(proxy.url + "/ws")
    assert error.value.status == 401


async def test_sign_in_by_first_message(start_proxy, client, sockets):
    proxy = await start_proxy(local_auth=MESSAGE_AUTH)
    token = f"{proxy.secrets.local_user}:{proxy.secrets.local_password}"
    ws = await client.ws_connect(proxy.url + "/ws", protocols=["prefect"])
    assert ws.protocol == "prefect"
    await ws.send_json({"type": "auth", "token": token})
    assert (await ws.receive()).data == 'echo {"type":"auth","token":null}'
    await ws.send_str("after")
    assert (await ws.receive()).data == "echo after"
    await ws.close()
    exchange = (await proxy.done())[0]
    assert exchange.user == proxy.secrets.local_user
    assert proxy.secrets.local_password.encode() not in exchange.request_body.data


@pytest.mark.parametrize("first", ['{"type":"auth","token":"a:b"}', "hello", "[1]"])
async def test_a_wrong_first_message_closes_1008(start_proxy, client, sockets, first):
    proxy = await start_proxy(local_auth=MESSAGE_AUTH)
    ws = await client.ws_connect(proxy.url + "/ws")
    await ws.send_str(first)
    message = await ws.receive()
    assert (message.type, message.data) == (WSMsgType.CLOSE, 1008)
    assert sockets["messages"] == []
    exchange = (await proxy.done())[0]
    assert exchange.verdict is Verdict.UNAUTHORIZED


async def test_silence_instead_of_a_first_message(start_proxy, client, sockets, monkeypatch):
    monkeypatch.setattr(relay, "FIRST_MESSAGE_TIMEOUT", 0.05)
    proxy = await start_proxy(local_auth=MESSAGE_AUTH)
    ws = await client.ws_connect(proxy.url + "/ws")
    async with asyncio.timeout(5):
        assert (await ws.receive()).data == 1008


async def test_a_local_credential_is_redacted_however_signed_in(start_proxy, client, sockets):
    proxy = await start_proxy(local_auth=MESSAGE_AUTH)
    ws = await client.ws_connect(proxy.url + "/ws", headers=proxy.auth)
    token = f"{proxy.secrets.local_user}:{proxy.secrets.local_password}"
    await ws.send_json({"type": "auth", "token": token})
    await ws.receive()
    assert sockets["messages"] == ['{"type":"auth","token":null}']
    await ws.close()


async def test_read_only_refuses_websockets_unless_listed(start_proxy, client, sockets):
    proxy = await start_proxy(policy={"read_only": True})
    with pytest.raises(aiohttp.WSServerHandshakeError) as error:
        await client.ws_connect(proxy.url + "/ws", headers=proxy.auth)
    assert error.value.status == 403
    listed = await start_proxy(policy={"read_only": True, "read_only_allow": ["WS /ws"]})
    ws = await client.ws_connect(listed.url + "/ws", headers=listed.auth)
    await ws.close()


async def test_a_rejected_token_is_retried(start_proxy, client, backend):
    class Tokens(NoAuth):
        number = 1

        async def headers(self):
            return {"Authorization": f"Bearer token-number-{self.number}"}

        async def rejected(self, used):
            self.number += 1
            return True

    async def handler(request):
        if request.headers["Authorization"].endswith("-1"):
            return web.Response(status=401)
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.send_str("in")
        await ws.close()
        return ws

    backend.routes["/ws"] = handler
    proxy = await start_proxy(Tokens(), local_auth={"mode": "none"})
    ws = await client.ws_connect(proxy.url + "/ws")
    assert (await ws.receive()).data == "in"
    await ws.close()
    exchange = (await proxy.done())[0]
    assert exchange.retried


@pytest.mark.parametrize("status", [302, 403])
async def test_a_refused_handshake_is_passed_back(start_proxy, client, backend, status):
    followed = []

    async def refuse(request):
        return web.Response(status=status, headers={"Location": f"{backend.url}/elsewhere"})

    async def elsewhere(request):
        followed.append(request.headers)
        return web.Response()

    backend.routes["/ws"] = refuse
    backend.routes["/elsewhere"] = elsewhere
    proxy = await start_proxy(local_auth={"mode": "none"})
    upgrade = {
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
    }
    async with client.get(proxy.url + "/ws", headers=upgrade, allow_redirects=False) as response:
        assert response.status == status
        assert response.headers["Location"] == f"{proxy.url}/elsewhere"
    assert not followed
    exchange = (await proxy.done())[0]
    assert exchange.status == status


async def test_stop_ends_open_websockets(start_proxy, client, sockets):
    proxy = await start_proxy()
    ws = await client.ws_connect(proxy.url + "/ws", headers=proxy.auth)
    await ws.send_str("hi")
    await ws.receive()
    async with asyncio.timeout(8):
        await proxy.server.stop()
        await sockets["closed"].wait()
    assert proxy.finished()[0].note == "proxy stopped"
    await ws.close()

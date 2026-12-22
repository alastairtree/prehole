"""Requests through real ssh connections: to an asyncssh server on loopback."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import os
import ssl
import subprocess
import sys
import tracemalloc

import aiohttp
import asyncssh
import pytest
from aiohttp import web
from conftest import echoed
from fake_idp import FakeIdP
from fake_ssh import FakeSsh

from prehole.auth.login import login
from prehole.auth.oauth import OAuthAuthenticator
from prehole.engine.events import Bus
from prehole.engine.server import ProxyServer
from prehole.engine.supervisor import Supervisor
from prehole.profile import OAuth, Profile, Tunnel
from prehole.secrets import Secrets
from prehole.store import Store
from prehole.tls import generate_cert
from prehole.tunnel import Answer, Kind, Need, TunnelPool, TunnelState
from prehole.tunnel.base import Tunnel as BaseTunnel
from prehole.tunnel.connector import TunnelConnector

FAR = "only-there.internal"  # a name only the ssh server can look up


@pytest.fixture(autouse=True)
def person(tmp_path, monkeypatch):
    """A home folder of its own: no real ssh config, keys or agent; and quick retries."""
    folder = tmp_path / "person"
    (folder / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    monkeypatch.setattr(BaseTunnel, "backoff", (0.05, 0.1))
    monkeypatch.setattr(BaseTunnel, "min_gap", 0.02)
    monkeypatch.setattr(BaseTunnel, "look", 0.05)
    return folder


@pytest.fixture
def key(person):
    """A key in the usual place."""
    key = asyncssh.generate_private_key("ssh-ed25519")
    key.write_private_key(str(person / ".ssh" / "id_ed25519"))
    return key


@pytest.fixture
async def ssh(key, home):
    """A server whose host key is already accepted, and which takes `key`."""
    server = await FakeSsh(keys=[key]).start()
    server.names[FAR] = "127.0.0.1"
    (home.root / "known_hosts").write_text(server.known_line)
    yield server
    await server.stop()


def far(backend) -> str:
    return backend.url.replace("127.0.0.1", FAR)


def tunnel_to(server: FakeSsh, **more) -> dict:
    return {"via": f"me@127.0.0.1:{server.port}", **more}


async def get(proxy, client, path="/", **options):
    async with client.get(proxy.url + path, headers=proxy.auth, **options) as response:
        return response.status, await response.read()


async def tunnelled(start_proxy, ssh, backend, **profile):
    profile.setdefault("url", far(backend))
    profile.setdefault("tunnel", tunnel_to(ssh))
    return await start_proxy(**profile)


async def reaches(lease, state: TunnelState) -> None:
    async with asyncio.timeout(10):
        while lease.status.state is not state:
            await lease.tunnel._changed.wait()


# -- where requests come out


async def test_the_far_side_makes_the_request(start_proxy, client, ssh, backend, monkeypatch):
    # a proxy of this machine's must not be asked for something made elsewhere
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    proxy = await tunnelled(start_proxy, ssh, backend)
    async with client.post(proxy.url + "/a?b=1", data=b"hello", headers=proxy.auth) as response:
        data = await response.json()
    assert data["target"] == "/a?b=1" and data["body"] == "hello"
    assert echoed(data, "Host") == [far(backend).removeprefix("http://")]
    assert ssh.requested == [(FAR, int(backend.url.rsplit(":", 1)[1]))]
    status = proxy.server.tunnel_status()
    assert status.state is TunnelState.OPEN and status.latency_ms is not None
    assert any("tunnel to 127.0.0.1: open" in e.message for e in proxy.events)


@pytest.mark.parametrize(
    ("named", "asked"),
    [("localhost", "localhost"), ("127.0.0.1", "127.0.0.1"), ("app.localhost", "localhost")],
)
async def test_loopback_names_mean_the_far_machine(start_proxy, client, ssh, backend, named, asked):
    port = backend.url.rsplit(":", 1)[1]
    ssh.names[asked] = "127.0.0.1"
    proxy = await tunnelled(start_proxy, ssh, backend, url=f"http://{named}:{port}")
    status, _ = await get(proxy, client)
    assert status == 200
    assert ssh.requested == [(asked, int(port))]


async def test_tls_runs_to_the_backend_and_checks_its_name(start_proxy, client, ssh, home):
    pair = generate_cert(home, "far", hosts=[FAR])
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(pair.cert, pair.key)

    async def hello(request):
        return web.Response(text="secret words")

    app = web.Application()
    app.router.add_get("/", hello)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context).start()
    port = runner.addresses[0][1]
    try:
        backend = {"ca_file": str(pair.cert)}
        url = f"https://{FAR}:{port}"
        proxy = await start_proxy(url=url, tunnel=tunnel_to(ssh), backend=backend)
        assert await get(proxy, client) == (200, b"secret words")
        # the same certificate under another name is refused
        ssh.names["other.internal"] = "127.0.0.1"
        wrong = await start_proxy(
            url=f"https://other.internal:{port}", tunnel=tunnel_to(ssh), backend=backend
        )
        status, body = await get(wrong, client)
        assert status == 502 and b"certificate" in body
    finally:
        await runner.cleanup()


async def test_websockets(start_proxy, client, ssh, backend):
    async def echo(request):
        socket = web.WebSocketResponse()
        await socket.prepare(request)
        async for message in socket:
            if message.data == "bye":
                await socket.close(code=4001, message=b"done")
            else:
                await socket.send_str(message.data * 2)
        return socket

    backend.routes["/ws"] = echo
    proxy = await tunnelled(start_proxy, ssh, backend)
    async with client.ws_connect(proxy.url + "/ws", headers=proxy.auth) as socket:
        await socket.send_str("x" * 500_000)
        assert await socket.receive_str(timeout=10) == "x" * 1_000_000
        await socket.send_str("bye")
        closed = await socket.receive(timeout=10)
        assert (closed.data, closed.extra) == (4001, "done")


async def test_half_close(ssh, home):
    async def reply_after_eof(reader, writer):
        data = await reader.read()
        writer.write(b"got " + data)
        writer.close()

    listener = await asyncio.start_server(reply_after_eof, "127.0.0.1", 0)
    port = listener.sockets[0].getsockname()[1]
    pool = TunnelPool()
    lease = pool.lease(Tunnel(**tunnel_to(ssh)), home, slug="x")
    received = asyncio.get_running_loop().create_future()

    class Client(asyncio.Protocol):
        data = b""

        def data_received(self, data):
            self.data += data

        def connection_lost(self, error):
            received.set_result((self.data, error))

    try:
        transport, _ = await lease.open("127.0.0.1", port, Client, None, None)
        transport.write(b"all of it")
        transport.write_eof()
        async with asyncio.timeout(10):
            assert await received == (b"got all of it", None)
    finally:
        await pool.close()
        listener.close()


async def test_a_stalled_reader_does_not_fill_memory(start_proxy, client, ssh, backend):
    total, chunk = 200 * 1024 * 1024, b"\0" * 65536
    sent = 0

    async def flood(request):
        nonlocal sent
        response = web.StreamResponse()
        response.content_length = total
        await response.prepare(request)
        while sent < total:
            await response.write(chunk)
            sent += len(chunk)
        return response

    backend.routes["/big"] = flood
    proxy = await tunnelled(start_proxy, ssh, backend, logging={"access": False})
    tracemalloc.start()
    try:
        async with client.get(proxy.url + "/big", headers=proxy.auth) as response:
            await response.content.readexactly(65536)
            # read nothing until the backend has been made to wait
            before = -1
            async with asyncio.timeout(30):
                while sent != before:
                    before = sent
                    await asyncio.wait([asyncio.create_task(asyncio.Event().wait())], timeout=0.5)
            assert sent < 64 * 1024 * 1024
            held, _ = tracemalloc.get_traced_memory()
            assert held < 40 * 1024 * 1024
            size = 65536
            async for data in response.content.iter_any():
                size += len(data)
        assert size == total
    finally:
        tracemalloc.stop()


async def test_a_large_upload(start_proxy, client, ssh, backend):
    async def count(request):
        size = 0
        async for data in request.content.iter_any():
            size += len(data)
        return web.Response(text=str(size))

    backend.routes["/up"] = count
    proxy = await tunnelled(start_proxy, ssh, backend)
    body = b"u" * (20 * 1024 * 1024)
    async with client.post(proxy.url + "/up", data=body, headers=proxy.auth) as response:
        assert await response.text() == str(len(body))


# -- when things go wrong


async def test_what_the_far_side_cannot_reach(start_proxy, client, ssh, backend):
    proxy = await tunnelled(start_proxy, ssh, backend, url=f"http://{FAR}:1")
    async with client.get(proxy.url + "/", headers=proxy.auth) as response:
        assert response.status == 502
        assert response.headers["X-Prehole-Error"] == "backend_unreachable"
        message = (await response.json())["message"]
    assert message.startswith(f"127.0.0.1 cannot connect to {FAR}:1: ")


async def test_a_server_that_will_not_forward(start_proxy, client, ssh, backend):
    ssh.forward = False
    proxy = await tunnelled(start_proxy, ssh, backend)
    status, body = await get(proxy, client)
    assert status == 502 and b"AllowTcpForwarding" in body


async def test_a_tunnel_that_breaks_mid_response(start_proxy, client, ssh, backend):
    release = asyncio.Event()

    async def half(request):
        response = web.StreamResponse()
        await response.prepare(request)  # no length: only the end of the stream ends it
        await response.write(b"half")
        await release.wait()
        return response

    backend.routes["/half"] = half
    proxy = await tunnelled(start_proxy, ssh, backend)
    async with client.get(proxy.url + "/half", headers=proxy.auth) as response:
        assert await response.content.readexactly(4) == b"half"
        ssh.drop()
        with pytest.raises(aiohttp.ClientPayloadError):
            await response.content.read()
    release.set()
    [exchange] = await proxy.done()
    assert exchange.note == "the ssh tunnel to 127.0.0.1 broke"
    # and it comes back by itself
    status, _ = await get(proxy, client)
    assert status == 200 and ssh.logins == 2


async def test_a_tunnel_that_breaks_before_the_response(start_proxy, client, ssh, backend):
    arrived, release = asyncio.Event(), asyncio.Event()

    async def slow(request):
        arrived.set()
        await release.wait()
        return web.Response()

    backend.routes["/slow"] = slow
    proxy = await tunnelled(start_proxy, ssh, backend)
    asking = asyncio.create_task(client.post(proxy.url + "/slow", headers=proxy.auth, data=b"x"))
    await arrived.wait()
    ssh.drop()
    async with await asking as response:
        assert response.status == 502
        assert response.headers["X-Prehole-Error"] == "tunnel_down"
        assert "broke" in (await response.json())["message"]
    release.set()


async def test_requests_wait_for_the_server_to_come_back(start_proxy, client, ssh, backend):
    proxy = await tunnelled(start_proxy, ssh, backend)
    await proxy.server.tunnel.ready()
    port = ssh.port
    await ssh.stop()
    await reaches(proxy.server.tunnel, TunnelState.BROKEN)
    asking = asyncio.create_task(get(proxy, client))
    again = await FakeSsh(keys=ssh.keys, host_key=ssh.host_key, port=port).start()
    again.names[FAR] = "127.0.0.1"
    try:
        status, _ = await asking
        assert status == 200
    finally:
        await again.stop()


async def test_a_server_that_is_not_there(start_proxy, client, ssh, backend):
    await ssh.stop()
    url = far(backend)
    limit = 5 if os.name == "nt" else 0.5  # Windows takes 2 s to say that nothing listens
    proxy = await start_proxy(url=url, tunnel=tunnel_to(ssh), backend={"connect_timeout": limit})
    async with client.get(proxy.url + "/", headers=proxy.auth) as response:
        assert response.status == 502
        assert response.headers["X-Prehole-Error"] == "tunnel_down"
        message = (await response.json())["message"]
    assert message.startswith("the ssh tunnel to 127.0.0.1 is not up: cannot connect")


# -- host keys


async def test_an_unknown_host_key_waits_for_a_person(start_proxy, client, ssh, backend, home):
    (home.root / "known_hosts").unlink()
    ssh.password = "hunter2"
    secrets = Secrets.generate()
    secrets.values["ssh_password"] = "hunter2"
    proxy = await tunnelled(start_proxy, ssh, backend, secrets=secrets)
    status, body = await get(proxy, client)
    assert status == 502 and b"run prehole tunnel p0" in body
    tunnel = proxy.server.tunnel_status()
    assert tunnel.state is TunnelState.NEEDS_YOU and tunnel.need is Need.HOST_KEY
    fingerprint = ssh.host_key.get_fingerprint("sha256")
    assert fingerprint.startswith("SHA256:") and fingerprint in tunnel.detail
    # nothing was said to a server nobody has vouched for
    assert ssh.users == [] and ssh.passwords_seen == []
    # accepted by another prehole: the running one notices
    (home.root / "known_hosts").write_text(ssh.known_line)
    await reaches(proxy.server.tunnel, TunnelState.OPEN)


async def test_accepting_writes_to_preholes_file_only(ssh, backend, home, person):
    (home.root / "known_hosts").unlink()
    asked = []

    async def yes(question):
        asked.append(question)
        return Answer("yes")

    pool = TunnelPool(yes)
    lease = pool.lease(Tunnel(**tunnel_to(ssh)), home, slug="x")
    try:
        assert (await lease.ready()).state is TunnelState.OPEN
        [question] = asked
        assert question.kind is Kind.HOST_KEY and question.key_type == "ssh-ed25519"
        assert question.fingerprint == ssh.host_key.get_fingerprint("sha256")
        assert (home.root / "known_hosts").read_text() == ssh.known_line
        assert not (person / ".ssh" / "known_hosts").exists()
        if os.name == "posix":
            assert (home.root / "known_hosts").stat().st_mode & 0o077 == 0
    finally:
        await pool.close()


@pytest.mark.parametrize("where", ["person", "prehole"])
async def test_a_changed_host_key_is_refused(ssh, backend, home, person, where):
    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode()
    path = home.root / "known_hosts"
    if where == "person":
        path.unlink()
        path = person / ".ssh" / "known_hosts"
    path.write_text(f"# mine\n[127.0.0.1]:{ssh.port} {other}")

    async def never(question):
        raise AssertionError("a changed key is not a question")

    pool = TunnelPool(never)
    lease = pool.lease(Tunnel(**tunnel_to(ssh)), home, slug="x")
    try:
        status = await lease.ready()
        assert status.state is TunnelState.NEEDS_YOU and status.need is Need.CHANGED_KEY
        assert f"{path} line 2" in status.detail and "HAS CHANGED" in status.detail
        assert ssh.users == []
        path.write_text(ssh.known_line)  # mended: it tries again by itself
        await reaches(lease, TunnelState.OPEN)
    finally:
        await pool.close()


async def test_revoked_hashed_and_portless_entries(ssh, home, person):
    (home.root / "known_hosts").unlink()
    kind, data = ssh.host_key.export_public_key("openssh").decode().split()[:2]
    salt = b"s" * 20
    hashed = hmac.new(salt, f"[127.0.0.1]:{ssh.port}".encode(), hashlib.sha1).digest()
    encoded = f"|1|{base64.b64encode(salt).decode()}|{base64.b64encode(hashed).decode()}"
    for text, state in [
        (f"{encoded} {kind} {data}\n", TunnelState.OPEN),
        (f"127.0.0.1 {kind} {data}\n", TunnelState.OPEN),  # for any port, as ssh falls back
        (f"127.0.0.1 {kind} {data}\n@revoked * {kind} {data}\n", TunnelState.NEEDS_YOU),
    ]:
        (person / ".ssh" / "known_hosts").write_text(text)
        pool = TunnelPool()
        lease = pool.lease(Tunnel(**tunnel_to(ssh)), home, slug="x")
        try:
            status = await lease.ready()
            assert status.state is state, status.detail
        finally:
            await pool.close()
    assert "revoked" in status.detail


# -- signing in


async def password_server(home, **options) -> FakeSsh:
    server = await FakeSsh(**options).start()
    (home.root / "known_hosts").write_text(server.known_line)
    return server


async def test_a_password_from_the_secrets(start_proxy, client, backend, home):
    server = await password_server(home, password="hunter2")
    secrets = Secrets.generate()
    secrets.values["ssh_password"] = "hunter2"
    try:
        proxy = await start_proxy(url=backend.url, tunnel=tunnel_to(server), secrets=secrets)
        status, _ = await get(proxy, client)
        assert status == 200
        assert server.passwords_seen == ["hunter2"]
        assert all("hunter2" not in e.message for e in proxy.events)
    finally:
        await server.stop()


async def test_a_wrong_password_is_tried_once(start_proxy, client, backend, home):
    server = await password_server(home, password="hunter2")
    secrets = Secrets.generate()
    secrets.values["ssh_password"] = "wrong"
    try:
        proxy = await start_proxy(url=backend.url, tunnel=tunnel_to(server), secrets=secrets)
        for _ in range(3):
            status, body = await get(proxy, client)
            assert status == 502 and b"password or code not accepted" in body
            assert b"wrong" not in body
        assert server.passwords_seen == ["wrong"]
        assert proxy.server.tunnel_status().need is Need.SIGN_IN
        # a changed secret is worth one more go
        fixed = proxy.server.secrets.model_copy(deep=True)
        fixed.values["ssh_password"] = "hunter2"
        assert proxy.server.reconfigure(proxy.server.profile, fixed) is False
        status, _ = await get(proxy, client)
        assert status == 200 and server.passwords_seen == ["wrong", "hunter2"]
    finally:
        await server.stop()


async def test_no_password_and_nobody_to_ask(backend, home):
    server = await password_server(home, password="hunter2")
    pool = TunnelPool()
    lease = pool.lease(Tunnel(**tunnel_to(server)), home, slug="x")
    try:
        status = await lease.ready()
        assert status.need is Need.PASSWORD
        assert "password needed for me@127.0.0.1" in status.detail
        assert "prehole tunnel x" in status.detail
        assert server.passwords_seen == []
    finally:
        await pool.close()
        await server.stop()


async def test_a_typed_password_is_kept_for_reconnecting_and_saved_if_asked(backend, home):
    server = await password_server(home, password="hunter2")
    asked, saved = [], {}
    answers = ["nope", "hunter2"]

    async def type_it(question):
        asked.append(question)
        return Answer(answers.pop(0), remember=True)

    pool = TunnelPool(type_it)
    lease = pool.lease(Tunnel(**tunnel_to(server)), home, slug="x", save=saved.__setitem__)
    try:
        assert (await lease.ready()).state is TunnelState.OPEN
        assert [q.wrong for q in asked] == [False, True]
        assert all(q.can_remember and q.kind is Kind.PASSWORD for q in asked)
        assert saved["ssh_password"] == "hunter2"
        assert saved["ssh_password_for"].startswith(f"me@127.0.0.1:{server.port} ")
        assert "hunter2" not in repr(Answer("hunter2"))
        server.drop()
        await reaches(lease, TunnelState.BROKEN)
        await reaches(lease, TunnelState.OPEN)
        assert len(asked) == 2 and server.logins == 2
    finally:
        await pool.close()
        await server.stop()


async def test_a_one_time_code(backend, home):
    server = await password_server(home, code="123456")
    asked = []

    async def type_it(question):
        asked.append(question)
        return Answer("123456")

    pool = TunnelPool(type_it)
    lease = pool.lease(Tunnel(**tunnel_to(server)), home, slug="x")
    try:
        status = await lease.ready()
        assert status.state is TunnelState.OPEN, status.detail
        [question] = asked
        assert question.kind is Kind.PROMPT and question.text == "Verification code:"
        assert not question.echo and not question.can_remember
    finally:
        await pool.close()
        await server.stop()


@pytest.mark.parametrize("how", ["asked", "stored", "nobody"])
async def test_a_key_with_a_passphrase(backend, home, person, how):
    key = asyncssh.generate_private_key("ssh-ed25519")
    path = person / "my.key"
    key.write_private_key(str(path), passphrase="open sesame")
    server = await password_server(home, keys=[key])
    asked = []

    async def type_it(question):
        asked.append(question)
        return Answer("guess" if len(asked) == 1 else "open sesame")

    pool = TunnelPool(type_it if how == "asked" else None)
    secrets = {"ssh_passphrase": "open sesame"} if how == "stored" else {}
    lease = pool.lease(
        Tunnel(**tunnel_to(server, key_file=str(path))), home, slug="x", secrets=lambda: secrets
    )
    try:
        status = await lease.ready()
        if how == "nobody":
            assert status.need is Need.PASSPHRASE, status.detail
        else:
            assert status.state is TunnelState.OPEN, status.detail
        if how == "asked":
            assert [(q.kind, q.wrong) for q in asked] == [
                (Kind.PASSPHRASE, False),
                (Kind.PASSPHRASE, True),
            ]
    finally:
        await pool.close()
        await server.stop()


async def test_keys_the_server_does_not_know(backend, home, key):
    server = await password_server(home, keys=[asyncssh.generate_private_key("ssh-ed25519")])
    pool = TunnelPool()
    lease = pool.lease(Tunnel(**tunnel_to(server)), home, slug="x")
    try:
        status = await lease.ready()
        assert status.need is Need.SIGN_IN and "ssh-add" in status.detail
    finally:
        await pool.close()
        await server.stop()


async def test_a_key_file_that_is_not_there(ssh, home):
    pool = TunnelPool()
    lease = pool.lease(Tunnel(**tunnel_to(ssh, key_file="/no/such")), home, slug="x")
    try:
        status = await lease.ready()
        assert status.need is Need.SETUP and "no ssh key file" in status.detail
    finally:
        await pool.close()


# -- the ssh config and jumps


async def test_a_host_of_the_ssh_config(start_proxy, client, backend, home, person):
    key = asyncssh.generate_private_key("ssh-ed25519")
    key.write_private_key(str(person / "work.key"))
    server = await FakeSsh(keys=[key]).start()
    server.names[FAR] = "127.0.0.1"
    (person / "hosts").write_text(server.known_line)
    (person / ".ssh" / "config").write_text(
        f"Host work\n  HostName 127.0.0.1\n  Port {server.port}\n  User deploy\n"
        f"  IdentityFile ~/missing\n  IdentityFile ~/work.key\n  UserKnownHostsFile ~/hosts\n"
        "  ForwardAgent yes\n"
    )
    try:
        proxy = await start_proxy(url=far(backend), tunnel={"via": "work"})
        status, _ = await get(proxy, client)
        assert status == 200 and server.users == ["deploy"]
    finally:
        await server.stop()


@pytest.mark.parametrize("how", ["profile", "config"])
async def test_jumping_through_another_machine(
    start_proxy, client, ssh, backend, home, person, how
):
    inner = await FakeSsh(keys=ssh.keys).start()
    inner.names[FAR] = "127.0.0.1"
    ssh.names["inner.internal"] = "127.0.0.1"
    kind, data = inner.host_key.export_public_key("openssh").decode().split()[:2]
    with (home.root / "known_hosts").open("a") as known:
        known.write(f"[inner.internal]:{inner.port} {kind} {data}\n")
    via = {"via": f"me@inner.internal:{inner.port}"}
    if how == "profile":
        via["jump"] = f"me@127.0.0.1:{ssh.port}"
    else:
        (person / ".ssh" / "config").write_text(
            f"Host inner.internal\n  ProxyJump me@127.0.0.1:{ssh.port}\n"
        )
    try:
        proxy = await start_proxy(url=far(backend), tunnel=via)
        status, body = await get(proxy, client)
        assert status == 200, body
        assert ssh.requested == [("inner.internal", inner.port)]
        assert inner.requested[0][0] == FAR
        await proxy.server.stop()  # before the server it goes through
    finally:
        await inner.stop()


async def test_a_stored_password_is_not_given_to_a_jump_host(ssh, home):
    jump = await FakeSsh(password="other").start()
    kind, data = jump.host_key.export_public_key("openssh").decode().split()[:2]
    with (home.root / "known_hosts").open("a") as known:
        known.write(f"[127.0.0.1]:{jump.port} {kind} {data}\n")
    pool = TunnelPool()
    lease = pool.lease(
        Tunnel(**tunnel_to(ssh, jump=f"me@127.0.0.1:{jump.port}")),
        home,
        slug="x",
        secrets=lambda: {"ssh_password": "hunter2"},
    )
    try:
        status = await lease.ready()
        assert status.need is Need.PASSWORD and str(jump.port) in status.detail
        assert jump.passwords_seen == []
    finally:
        await pool.close()
        await jump.stop()


async def test_giving_up_on_a_connection_leaves_none_behind(ssh, home):
    closed = asyncio.Event()

    async def held(reader, writer):
        await reader.read()
        closed.set()
        writer.close()

    listener = await asyncio.start_server(held, "127.0.0.1", 0)
    port = listener.sockets[0].getsockname()[1]
    pool = TunnelPool()
    lease = pool.lease(Tunnel(**tunnel_to(ssh)), home, slug="x")
    try:
        await lease.ready()
        opening = asyncio.create_task(lease.open("127.0.0.1", port, asyncio.Protocol, None, None))
        await asyncio.sleep(0)  # the request for the channel is on its way
        opening.cancel()
        async with asyncio.timeout(10):
            await closed.wait()
    finally:
        await pool.close()
        listener.close()


# -- sharing and closing


async def test_one_connection_for_all_and_closed_with_the_last(ssh, backend, home, client):
    pool = TunnelPool()
    servers = []
    for name in ("a", "b"):
        profile = Profile(url=far(backend), tunnel=Tunnel(**tunnel_to(ssh)))
        server = ProxyServer(name, profile, Secrets.generate(), home, Bus(), tunnels=pool)
        await server.start()
        await server.tunnel.ready()
        servers.append(server)
    tunnel = servers[0].tunnel.tunnel
    assert servers[1].tunnel.tunnel is tunnel and ssh.logins == 1
    await servers[0].stop()
    assert tunnel.status.state is TunnelState.OPEN
    await servers[1].stop()
    assert tunnel.status.state is TunnelState.CLOSED
    assert servers[1].tunnel_status().state is TunnelState.CLOSED
    async with asyncio.timeout(10):
        await ssh.connections[0].wait_closed()


async def test_a_changed_tunnel_restarts_the_proxy_and_an_edit_does_not_sign_in_again(
    ssh, backend, home
):
    store = Store(home)
    slug = store.create(Profile(url=far(backend), tunnel=Tunnel(**tunnel_to(ssh))))
    supervisor = Supervisor(store)
    try:
        await supervisor.start()
        first = supervisor.proxies[slug]
        await first.tunnel.ready()

        def move(profile):
            profile.listen.port = 0
            return profile

        store.update(slug, move)  # a restart, the same tunnel
        await supervisor.refresh()
        second = supervisor.proxies[slug]
        assert second is not first
        await second.tunnel.ready()
        assert ssh.logins == 1

        def elsewhere(profile):
            profile.tunnel.via = f"other@127.0.0.1:{ssh.port}"
            return profile

        store.update(slug, elsewhere)
        await supervisor.refresh()
        await supervisor.proxies[slug].tunnel.ready()
        assert ssh.users == ["me", "other"]
    finally:
        await supervisor.close()


# -- sign-in through the tunnel


@pytest.mark.parametrize("sign_in", [True, False])
async def test_tokens_through_the_tunnel(ssh, backend, home, client, sign_in):
    store = Store(home)
    async with FakeIdP() as idp:
        port = int(idp.origin.rsplit(":", 1)[1])
        idp.origin = idp.origin.replace("127.0.0.1", FAR if sign_in else "127.0.0.1")
        oauth = OAuth(issuer=idp.issuer, client_id="service", flow="client_credentials")
        profile = Profile(url=far(backend), oauth=oauth, tunnel=Tunnel(**tunnel_to(ssh)))
        profile.tunnel.sign_in = sign_in
        slug = store.create(profile, Secrets(client_secret=idp.client_secret))
        if sign_in:
            await login(slug, store)
            assert (FAR, port) in ssh.requested
            store.update_secrets(slug, lambda s: setattr(s, "token", None))
        ssh.requested.clear()
        pool = TunnelPool()
        server = ProxyServer(
            slug,
            store.load(slug),
            store.secrets(slug),
            home,
            Bus(),
            OAuthAuthenticator(slug, store),
            tunnels=pool,
        )
        await server.start()
        try:
            secrets = server.secrets
            auth = aiohttp.encode_basic_auth(secrets.local_user, secrets.local_password)
            async with client.get(server.url, headers={"Authorization": auth}) as response:
                assert response.status == 200, await response.text()
            assert ((FAR, port) in ssh.requested) is sign_in
        finally:
            await server.stop()


# -- housekeeping


def test_no_tunnel_no_asyncssh():
    code = (
        "import sys, prehole.engine.supervisor, prehole.cli.app, prehole.profile\n"
        "assert 'asyncssh' not in sys.modules"
    )
    subprocess.run([sys.executable, "-c", code], check=True)


async def test_an_aiohttp_without_the_hook_is_refused(monkeypatch):
    monkeypatch.delattr(aiohttp.TCPConnector, "_wrap_create_connection")
    with pytest.raises(RuntimeError, match="_wrap_create_connection is gone"):
        TunnelConnector(None)


async def test_through_a_socks_proxy(start_proxy, client, backend):
    """What `ssh -D` offers: names are passed on, to be looked up over there."""
    asked = []

    async def pipe(reader, writer):
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        writer.close()

    async def socks(reader, writer):
        assert await reader.readexactly(3) == b"\x05\x01\x00"
        writer.write(b"\x05\x00")
        head = await reader.read(4)
        if not head:
            writer.close()
            return
        assert head == b"\x05\x01\x00\x03"
        name = (await reader.readexactly((await reader.readexactly(1))[0])).decode()
        port = int.from_bytes(await reader.readexactly(2), "big")
        asked.append((name, port))
        if name != FAR:
            writer.write(b"\x05\x05\x00\x01" + bytes(6))
            writer.close()
            return
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"\x05\x00\x00\x01" + bytes(6))
        await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))

    server = await asyncio.start_server(socks, "127.0.0.1", 0)
    via = f"socks5://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    try:
        proxy = await start_proxy(url=far(backend), tunnel={"via": via})
        status, _ = await get(proxy, client)
        assert status == 200 and asked == [(FAR, int(backend.url.rsplit(":", 1)[1]))]
        refused = await start_proxy(url="http://elsewhere.internal", tunnel={"via": via})
        status, body = await get(refused, client)
        assert status == 502 and b"connection refused" in body
        server.close()
        gone = await start_proxy(
            url=far(backend), tunnel={"via": via}, backend={"connect_timeout": 0.5}
        )
        status, body = await get(gone, client)
        assert status == 502 and b"tunnel_down" in body and b"Connect call" not in body
    finally:
        server.close()

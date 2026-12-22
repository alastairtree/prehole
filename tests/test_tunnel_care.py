"""Care with other people's accounts and secrets: what is sent, how often, and what is asked."""

# ruff: noqa: F811 - the fixtures are test_tunnel's
from __future__ import annotations

import asyncio
import os
import shutil
import struct
import tempfile

import asyncssh
import pytest
from fake_ssh import FakeSsh
from test_tunnel import FAR, key, person, reaches, ssh, tunnel_to  # noqa: F401

from prehole.engine.supervisor import Supervisor
from prehole.paths import Home
from prehole.profile import Profile, Tunnel
from prehole.secrets import Secrets
from prehole.store import Store, import_warnings
from prehole.tunnel import Answer, Kind, Need, TunnelError, TunnelPool, TunnelState, hostkeys
from prehole.tunnel.command import parse_where
from prehole.tunnel.refusals import Refusals

OATH = "One-time password (OATH) for `me': "


def trust(home: Home, server: FakeSsh) -> None:
    with (home.root / "known_hosts").open("a") as file:
        file.write(server.known_line)


async def serving(home: Home, **options) -> FakeSsh:
    server = await FakeSsh(**options).start()
    trust(home, server)
    return server


class Person:
    """An asker that answers from a list, and keeps what it was asked."""

    def __init__(self, *answers: str, remember: bool = False) -> None:
        self.answers = list(answers)
        self.remember = remember
        self.asked = []

    async def __call__(self, question):
        self.asked.append(question)
        if not self.answers:
            return None
        keep = self.remember and question.can_remember
        return Answer(self.answers.pop(0), remember=keep)


async def once(home, server, person_=None, secrets=None, saved=None, fresh=False, **settings):
    """One attempt by one run of prehole: its own pool, as another process would have."""
    pool = TunnelPool(person_)
    lease = pool.lease(
        Tunnel(**tunnel_to(server, **settings)),
        home,
        slug="x",
        secrets=lambda: secrets or {},
        save=None if saved is None else saved.__setitem__,
    )
    try:
        if fresh:
            lease.retry()
        return await lease.ready()
    finally:
        await pool.close()


async def settles(lease) -> None:
    async with asyncio.timeout(10):
        await lease.ready()


# -- what is taken for the password


@pytest.mark.parametrize(
    "prompt",
    [
        OATH,
        "Verification password: ",
        "New password: ",
        "(current) UNIX password: ",
        "Password for token: ",
    ],
)
async def test_only_a_plain_password_prompt_gets_the_password(home, prompt):
    server = await serving(home, script=[("Password: ", "hunter2"), (prompt, "123456")])
    person_ = Person("123456", remember=True)
    saved: dict[str, str] = {}
    try:
        status = await once(home, server, person_, {"ssh_password": "hunter2"}, saved)
        assert status.state is TunnelState.OPEN, status.detail
        [question] = person_.asked
        assert question.kind is Kind.PROMPT and question.text == prompt.strip()
        assert not question.can_remember and not question.wrong
        assert server.answers == ["hunter2", "123456"]
        assert saved.get("ssh_password", "hunter2") == "hunter2"
    finally:
        await server.stop()


@pytest.mark.parametrize("prompt", ["Password:", "me@host's password: ", "Password for me@host: "])
async def test_ways_a_server_asks_for_the_password(home, prompt):
    server = await serving(home, script=[(prompt, "hunter2")])
    try:
        status = await once(home, server, secrets={"ssh_password": "hunter2"})
        assert status.state is TunnelState.OPEN, status.detail
    finally:
        await server.stop()


async def test_a_wrong_code_says_so_and_a_menu_keeps_its_lines(home):
    menu = "Duo login\n\n 1. Push\n 2. Call\n\nPasscode or option (1-2): "
    server = await serving(home, script=[(menu, "1")])
    person_ = Person("9", "1")
    try:
        status = await once(home, server, person_)
        assert status.state is TunnelState.OPEN, status.detail
        assert [q.wrong for q in person_.asked] == [False, True]
        assert person_.asked[0].text == menu.strip()
    finally:
        await server.stop()


async def test_only_the_password_that_worked_is_kept(home):
    server = await serving(home, password="hunter2")
    person_, saved = Person("wrong", "hunter2"), {}

    async def keeps_once(question):
        answer = await person_(question)
        # the box is ticked the first time, and left alone the second
        return Answer(answer.value, remember=len(person_.asked) == 1)

    try:
        status = await once(home, server, keeps_once, saved=saved)
        assert status.state is TunnelState.OPEN
        assert saved == {}
        assert [q.remembered for q in person_.asked] == [False, True]
    finally:
        await server.stop()


async def test_the_key_file_is_offered_to_a_jump_host_too(ssh, home, person):
    jump = await serving(home, keys=ssh.keys)
    usual = str(person / ".ssh" / "id_ed25519")
    try:
        status = await once(home, ssh, jump=f"me@127.0.0.1:{jump.port}", key_file=usual)
        assert status.state is TunnelState.OPEN, status.detail
    finally:
        await jump.stop()


# -- never again without a person


async def test_a_refused_password_is_not_sent_by_the_next_run(home, person):
    server = await serving(home, password="right")
    wrong = {"ssh_password": "wrong"}
    try:
        for _ in range(4):
            status = await once(home, server, secrets=wrong)
            assert status.need in (Need.SIGN_IN, Need.PASSWORD), status.detail
        assert server.passwords_seen == ["wrong"]
        assert len(server.connections) == 1  # nothing to send, so no call is made
        kept = (home.run / ".ssh-refused.json").read_text()
        assert "wrong" not in kept
        # a changed secret is another matter
        assert (await once(home, server, secrets={"ssh_password": "right"})).state == "open"
        assert server.passwords_seen == ["wrong", "right"]
    finally:
        await server.stop()


async def test_a_person_clears_what_was_refused(home):
    server = await serving(home, password="new")
    secrets = {"ssh_password": "new"}
    server.password = "old"
    try:
        await once(home, server, secrets=secrets)
        server.password = "new"  # mended on the server
        await once(home, server, secrets=secrets)
        assert server.passwords_seen == ["new"]
        status = await once(home, server, secrets=secrets, fresh=True)
        assert status.state is TunnelState.OPEN
    finally:
        await server.stop()


async def test_refused_keys_are_not_offered_again(home, key):
    server = await serving(home, keys=[asyncssh.generate_private_key("ssh-ed25519")])
    try:
        for _ in range(3):
            assert (await once(home, server)).need is Need.SIGN_IN
        assert len(server.connections) == 1
        server.keys = [key]
        assert (await once(home, server, fresh=True)).state is TunnelState.OPEN
    finally:
        await server.stop()


async def test_edits_to_other_things_send_nothing_again(home, person):
    server = await serving(home, password="right")
    store = Store(home)
    secrets = Secrets.generate()
    secrets.values["ssh_password"] = "wrong"
    profile = Profile(url="http://localhost:1", tunnel=Tunnel(**tunnel_to(server)))
    slug = store.create(profile, secrets)
    supervisor = Supervisor(store)
    try:
        await supervisor.start()
        lease = supervisor.proxies[slug].tunnel
        await settles(lease)

        def toggle(changed):
            changed.policy.read_only = not changed.policy.read_only
            return changed

        for _ in range(3):
            store.update(slug, toggle)
            await supervisor.refresh()
            (person / ".ssh" / "known_hosts").write_text("# someone else's machine\n")
            # longer than the tunnel takes to look at the files
            done, _ = await asyncio.wait(
                [asyncio.create_task(lease.tunnel._changed.wait())], timeout=0.3
            )
            assert not done
        assert server.passwords_seen == ["wrong"]
    finally:
        await supervisor.close()
        await server.stop()


async def test_a_server_that_hangs_up_on_a_key_is_tried_twice(home, key):
    server = await serving(home, keys=[key], drop_on_key=True)
    try:
        status = await once(home, server)
        pool = TunnelPool()
        lease = pool.lease(Tunnel(**tunnel_to(server)), home, slug="x")
        try:
            lease.start()
            await reaches(lease, TunnelState.NEEDS_YOU)
            assert "hung up" in lease.status.detail
        finally:
            await pool.close()
        assert status.state is TunnelState.BROKEN
        assert server.keys_seen == 3  # one run alone, then two
    finally:
        await server.stop()


async def test_a_server_that_hangs_up_after_sign_in_is_backed_off_from(home, key, monkeypatch):
    server = await serving(home, keys=[key], drop_after_login=True)
    waits = []
    pool = TunnelPool()
    lease = pool.lease(Tunnel(**tunnel_to(server)), home, slug="x")
    rest = lease.tunnel._rest

    async def watched(delay):
        waits.append(delay)
        await rest(0.01)

    monkeypatch.setattr(lease.tunnel, "_rest", watched)
    try:
        lease.start()
        async with asyncio.timeout(10):
            while len(waits) < 3:
                await lease.tunnel._changed.wait()
        backoff = lease.tunnel.backoff
        assert waits[:3] == [backoff[0], backoff[1], backoff[1]]
    finally:
        await pool.close()
        await server.stop()


async def agent_that_waits(path: str, blob: bytes, asked: list):
    """An ssh agent with one key that wants a touch nobody gives."""

    def packed(data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + data

    async def serve(reader, writer):
        try:
            while True:
                (size,) = struct.unpack(">I", await reader.readexactly(4))
                message = await reader.readexactly(size)
                if message[0] == 11:
                    body = b"\x0c" + struct.pack(">I", 1) + packed(blob) + packed(b"k")
                    writer.write(packed(body))
                elif message[0] == 13:
                    asked.append(message)
                else:
                    writer.write(packed(b"\x05"))
        except asyncio.IncompleteReadError:
            writer.close()

    return await asyncio.start_unix_server(serve, path)


@pytest.mark.skipif(os.name == "nt", reason="the agent is a named pipe there")
async def test_a_touch_that_never_comes_asks_once(home, monkeypatch):
    held = asyncssh.generate_private_key("ssh-ed25519")
    asked: list = []
    folder = tempfile.mkdtemp(dir="/tmp")  # macOS takes 104 characters, less than tmp_path has
    path = f"{folder}/a"
    agent = await agent_that_waits(path, held.public_data, asked)
    monkeypatch.setenv("SSH_AUTH_SOCK", path)
    server = await serving(home, keys=[held], login_timeout=1.5)
    pool = TunnelPool()
    lease = pool.lease(Tunnel(**tunnel_to(server)), home, slug="x", connect_timeout=0.5)
    try:
        lease.start()
        await reaches(lease, TunnelState.NEEDS_YOU)  # not after our own, shorter, limit
        assert "no touch" in lease.status.detail
        assert len(asked) == 1
    finally:
        await pool.close()
        agent.close()
        shutil.rmtree(folder)
        await server.stop()


@pytest.mark.parametrize("kind", ["password", "keyboard"])
async def test_a_server_that_stops_waiting_is_not_called_again(home, kind):
    options = {"password": "right"} if kind == "password" else {"script": [("Code: ", "1")]}
    server = await serving(home, login_timeout=1, **options)
    withdrawn = asyncio.Event()

    async def away(question):
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            withdrawn.set()
            raise

    pool = TunnelPool(away)
    lease = pool.lease(Tunnel(**tunnel_to(server)), home, slug="x")
    try:
        lease.start()
        await reaches(lease, TunnelState.NEEDS_YOU)
        async with asyncio.timeout(10):
            await withdrawn.wait()
        assert "no answer in time" in lease.status.detail
        assert len(server.connections) == 1
    finally:
        await pool.close()
        await server.stop()


async def test_stop_asking_withdraws_the_question(home):
    server = await serving(home, password="right")
    asked, withdrawn = asyncio.Event(), asyncio.Event()

    async def slow(question):
        asked.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            withdrawn.set()
            raise

    pool = TunnelPool(slow)
    lease = pool.lease(Tunnel(**tunnel_to(server)), home, slug="x")
    try:
        lease.start()
        async with asyncio.timeout(10):
            await asked.wait()
            pool.stop_asking()
            await withdrawn.wait()
        await reaches(lease, TunnelState.NEEDS_YOU)
        assert lease.status.need is Need.PASSWORD
    finally:
        await pool.close()
        await server.stop()


# -- whose password, and jump hosts


async def test_a_saved_password_belongs_to_one_machine(home):
    first = await serving(home, password="secretA")
    second = await serving(home, password="secretB")
    secrets: dict[str, str] = {"ssh_password": "secretA"}
    try:
        assert (await once(home, first, secrets=secrets, saved=secrets)).state == "open"
        assert secrets["ssh_password_for"].startswith(f"me@127.0.0.1:{first.port} ")
        status = await once(home, second, secrets=secrets)
        assert status.need is Need.PASSWORD and f":{first.port}" in status.detail
        assert second.passwords_seen == []
        person_ = Person("secretB", remember=True)
        assert (await once(home, second, person_, secrets, secrets)).state == "open"
        assert secrets["ssh_password"] == "secretB"
        assert secrets["ssh_password_for"].startswith(f"me@127.0.0.1:{second.port} ")
        # one that was changed by hand is for wherever it is used next
        secrets["ssh_password"] = "secretA"
        assert (await once(home, first, secrets=secrets, saved=secrets)).state == "open"
    finally:
        await first.stop()
        await second.stop()


async def test_a_jump_host_is_signed_in_to_once(home, ssh):
    jump = await serving(home, script=[("Password: ", "jumppw")])
    person_ = Person("jumppw", "jumppw", "jumppw")
    pool = TunnelPool(person_)
    settings = Tunnel(via="me@127.0.0.1:1", jump=f"me@127.0.0.1:{jump.port}")
    lease = pool.lease(settings, home, slug="x")
    try:
        lease.start()
        for _ in range(3):  # the far machine stays unreachable
            await reaches(lease, TunnelState.BROKEN)
            await reaches(lease, TunnelState.CONNECTING)
        assert len(person_.asked) == 1 and jump.logins == 1
    finally:
        await pool.close()
        await jump.stop()
    assert all(c.is_closed() for c in jump.connections) or not jump.connections


async def test_what_to_run_when_only_the_running_prehole_can_be_told(home, ssh):
    jump = await serving(home, password="jumppw")
    try:
        status = await once(home, ssh, jump=f"me@127.0.0.1:{jump.port}")
        assert "prehole up x" in status.detail and status.detail.startswith("password needed")
        assert status.detail.index(" (run prehole tunnel") > 0
    finally:
        await jump.stop()


# -- host keys and configs


def other_key() -> str:
    public = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh")
    return " ".join(public.decode().split()[:2])


@pytest.mark.parametrize("kind", ["ssh-ed25519", "ssh-rsa"])
async def test_an_entry_for_port_22_says_nothing_of_another_port(ssh, home, person, kind):
    public = asyncssh.generate_private_key(kind).export_public_key("openssh").decode()
    (home.root / "known_hosts").write_text("")
    (person / ".ssh" / "known_hosts").write_text("127.0.0.1 " + " ".join(public.split()[:2]) + "\n")
    person_ = Person("yes")
    status = await once(home, ssh, person_)
    assert status.state is TunnelState.OPEN, status.detail
    assert [q.kind for q in person_.asked] == [Kind.HOST_KEY]


async def test_a_file_without_a_last_newline(ssh, home):
    (home.root / "known_hosts").write_text(f"old.example {other_key()}")
    assert (await once(home, ssh, Person("yes"))).state is TunnelState.OPEN
    assert (home.root / "known_hosts").read_text().splitlines()[1] == ssh.known_line.strip()


async def test_one_new_machine_is_asked_about_once(ssh, home):
    (home.root / "known_hosts").unlink()
    person_ = Person("yes", "yes", "yes")
    pool = TunnelPool(person_)
    leases = [
        pool.lease(Tunnel(via=f"{u}@127.0.0.1:{ssh.port}"), home, slug=u) for u in ("a", "b", "c")
    ]
    try:
        states = await asyncio.gather(*(lease.ready() for lease in leases))
        assert [s.state for s in states] == [TunnelState.OPEN] * 3
        assert len(person_.asked) == 1
    finally:
        await pool.close()


async def test_match_final_and_localnetwork(ssh, home, person):
    (home.root / "known_hosts").write_text(
        ssh.known_line.replace(f"[127.0.0.1]:{ssh.port}", "real.example")
    )
    (person / ".ssh" / "config").write_text(
        "Match final host 127.0.0.1\n  HostKeyAlias real.example\n"
        "Match localnetwork 203.0.113.0/24\n  Compression yes\n"
    )
    status = await once(home, ssh)
    assert status.state is TunnelState.OPEN, status.detail


async def test_what_was_typed_is_named_with_where_it_goes(ssh, home, person):
    (person / ".ssh" / "config").write_text(f"Host box\n  HostName 127.0.0.1\n  Port {ssh.port}\n")
    (home.root / "known_hosts").unlink()
    pool = TunnelPool()
    lease = pool.lease(Tunnel(via="me@box"), home, slug="x")
    try:
        status = await lease.ready()
        assert f"me@box (me@127.0.0.1:{ssh.port})" in status.detail
    finally:
        await pool.close()


async def test_sha1_key_exchange_is_not_offered(home, key):
    server = await serving(home, keys=[key], kex_algs=["diffie-hellman-group14-sha1"])
    try:
        assert (await once(home, server)).state is TunnelState.BROKEN
    finally:
        await server.stop()


async def test_a_released_lease_opens_nothing(ssh, home):
    pool = TunnelPool()
    lease = pool.lease(Tunnel(**tunnel_to(ssh)), home, slug="x")
    await lease.ready()
    await lease.release()
    with pytest.raises(TunnelError, match="closed"):
        await lease.open(FAR, 80, asyncio.Protocol, None, None)
    await lease.ready()
    assert ssh.logins == 1


# -- what a person types


def test_a_capital_scheme_is_still_socks():
    profile = Profile(url="http://localhost", tunnel=Tunnel(via="SOCKS5://127.0.0.1:1080"))
    assert profile.tunnel.via == "socks5://127.0.0.1:1080"
    assert "SOCKS proxy" in " ".join(import_warnings(profile))
    with pytest.raises(ValueError, match="SOCKS"):
        Tunnel(via="SOCKS5://127.0.0.1:1080", jump="hop")


def test_common_ssh_commands(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert parse_where("$ ssh -A -X -Y me@h").via == "me@h"
    assert parse_where("ssh -i mykey.pem me@h").key_file == str(tmp_path / "mykey.pem")
    assert parse_where("me@h", key_file="k").key_file == str(tmp_path / "k")
    for kept in ("~/k.pem", "/k.pem", "C:\\keys\\k.pem"):
        assert parse_where("me@h", key_file=kept).key_file == kept
    for text, says in [
        ("ssh -4 me@h", "leave out -4"),
        ("ssh -o StrictHostKeyChecking=no me@h", "leave out -o StrictHostKeyChecking"),
        ("me@h -p 2222", "me@h:2222"),
        ("sudo ssh me@h", "leave out sudo"),
        ("gcloud compute ssh box", "neither user@host nor an ssh command"),
    ]:
        with pytest.raises(ValueError, match=says):
            parse_where(text)


def test_refusals_survive_a_home_that_cannot_be_written(tmp_path):
    (tmp_path / "run").write_text("a file, so no folder can be made")
    refusals = Refusals(tmp_path)
    refusals.record("a@b:22", passwords=["x"])
    refusals.acted()
    assert not refusals.get("a@b:22")


def test_lookup_keeps_the_port_apart(tmp_path):
    path = tmp_path / "known"
    path.write_text(f"h {other_key()}\n")
    known = hostkeys.lookup([path], "h", 2222)
    assert not known.keys and len(known.loose) == 1
    assert len(hostkeys.lookup([path], "h", 22).keys) == 1

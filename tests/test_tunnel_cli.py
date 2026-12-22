"""The command line with tunnels: add --via, tunnel, set, ls, exec, and what is asked."""

from __future__ import annotations

import asyncio
import json
import sys
import threading

import asyncssh
import pytest
from aiohttp import web
from fake_ssh import FakeSsh
from typer.testing import CliRunner

from prehole.cli import ask
from prehole.cli.app import app
from prehole.paths import Home
from prehole.store import Store
from prehole.tunnel import Kind, Question

FAR = "only-there.internal"
runner = CliRunner()


class Elsewhere:
    """The ssh server and a backend, in a thread: each command runs a loop of its own."""

    def __init__(self, key, **options) -> None:
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self._do(self._start(key, options))

    def _do(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result(20)

    async def _start(self, key, options):
        async def answer(request):
            return web.Response(text=f"answered {request.path}")

        application = web.Application()
        application.router.add_route("*", "/{path:.*}", answer)
        self.runner = web.AppRunner(application)
        await self.runner.setup()
        await web.TCPSite(self.runner, "127.0.0.1", 0).start()
        self.url = f"http://{FAR}:{self.runner.addresses[0][1]}"
        options.setdefault("keys", [key])
        self.ssh = await FakeSsh(**options).start()
        self.ssh.names[FAR] = "127.0.0.1"
        self.via = f"me@127.0.0.1:{self.ssh.port}"

    def stop(self) -> None:
        async def stop():
            await self.ssh.stop()
            await self.runner.cleanup()

        self._do(stop())
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join()
        self.loop.close()


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch) -> Home:
    folder = tmp_path / "person"
    (folder / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    monkeypatch.setenv("PREHOLE_HOME", str(tmp_path / "home"))
    return Home.default()


@pytest.fixture
def key(tmp_path):
    key = asyncssh.generate_private_key("ssh-ed25519")
    key.write_private_key(str(tmp_path / "person" / ".ssh" / "id_ed25519"))
    return key


@pytest.fixture
def there(key):
    elsewhere = Elsewhere(key)
    yield elsewhere
    elsewhere.stop()


def run(*args: str, code: int = 0, **kwargs):
    result = runner.invoke(app, list(args), **kwargs)
    assert result.exit_code == code, f"{args}: {result.output!r} {result.exception!r}"
    return result


def trust(home: Home, there: Elsewhere) -> None:
    Store(home)  # makes the folder
    (home.root / "known_hosts").write_text(there.ssh.known_line)


def test_add_looks_from_there(home, there):
    trust(home, there)
    out = run("add", there.url, "--name", "far", "--via", there.via).output
    assert "via 127.0.0.1" in out
    assert there.ssh.requested  # the probe went through
    assert Store(home).load("far").tunnel.via == there.via
    assert "via 127.0.0.1" in run("ls").output
    assert f"via {there.via}" in run("show", "far").output
    assert "via 127.0.0.1" in run("status").output
    assert json.loads(run("ls", "--json").output)[0]["via"] == there.via


def test_add_takes_a_whole_ssh_command(home):
    command = "ssh -i ~/k.pem -p 2222 -J hop ubuntu@10.0.0.1"
    run("add", "http://localhost:8080", "--name", "p", "--via", command, "--no-probe")
    tunnel = Store(home).load("p").tunnel
    assert (tunnel.via, tunnel.key_file, tunnel.jump) == (
        "ubuntu@10.0.0.1:2222",
        "~/k.pem",
        "hop",
    )
    out = run("add", "http://x", "--via", "me:hunter2@h", "--no-probe", code=1).output
    assert "ssh_password" in out and "hunter2" not in out
    assert "--via" in run("add", "http://x", "--jump", "h", "--no-probe", code=1).output


def test_a_pasted_command_replaces_key_and_jump(home):
    run("add", "http://localhost:8080", "--name", "p", "--no-probe")
    run("set", "p", "tunnel.via=ssh -J hop -i ~/k me@server")
    run("set", "p", "tunnel.via=ssh other@elsewhere")
    tunnel = Store(home).load("p").tunnel
    assert (tunnel.via, tunnel.key_file, tunnel.jump) == ("other@elsewhere", "", "")


def test_set_takes_a_pasted_command(home):
    run("add", "http://localhost:8080", "--name", "p", "--no-probe")
    run("set", "p", "tunnel.via=ssh -p 2200 me@h", "tunnel.sign_in=true")
    assert run("get", "p", "tunnel.via").output.strip() == "me@h:2200"
    assert Store(home).load("p").tunnel.sign_in
    assert "-L" in run("set", "p", "tunnel.via=ssh -L 1:a:2 h", code=1).output
    run("set", "p", "tunnel.via=")
    assert not Store(home).load("p").tunnel.via
    assert "has no tunnel" in run("tunnel", "p", code=1).output


def test_tunnel_check(home, there):
    run("add", there.url, "--name", "p", "--via", there.via, "--no-probe")
    out = run("tunnel", "p", "--check", code=1).output
    assert "needs you" in out and "host key" in out and "prehole tunnel p" in out
    trust(home, there)
    out = run("tunnel", "p", "--check").output
    assert "open" in out and "ms" in out
    assert "Requests come out of 127.0.0.1" in out and "answers from there (HTTP 200)" in out
    run("set", "p", f"url=http://{FAR}:1")
    out = run("tunnel", "p", "--check", code=1).output
    assert "does not answer" in out and "cannot connect to" in out


def test_tunnel_asks_on_the_terminal(home, there, monkeypatch):
    run("add", there.url, "--name", "p", "--via", there.via, "--no-probe")
    monkeypatch.setattr("prehole.cli.tunnels.interactive", lambda: True)
    asked = []

    async def line(prompt, hidden=False):
        asked.append(prompt)
        return "y"

    monkeypatch.setattr(ask, "_read", line)
    assert "open" in run("tunnel", "p").output
    assert there.ssh.host_key.get_fingerprint("sha256") in asked[0]
    assert there.ssh.known_line == (home.root / "known_hosts").read_text()


def test_a_password_asked_and_kept(home, key, monkeypatch):
    there = Elsewhere(key, keys=[], password="hunter2")
    try:
        trust(home, there)
        run("add", there.url, "--name", "p", "--via", there.via, "--no-probe")
        monkeypatch.setattr("prehole.cli.tunnels.interactive", lambda: True)

        async def typed(prompt, hidden=False):
            return "hunter2" if hidden else "y"

        monkeypatch.setattr(ask, "_read", typed)
        out = run("tunnel", "p").output
        assert "hunter2" not in out
        kept = Store(home).secrets("p").values
        assert kept["ssh_password"] == "hunter2"
        assert kept["ssh_password_for"].startswith(f"me@127.0.0.1:{there.ssh.port} ")
        assert "open" in run("tunnel", "p", "--check").output
        assert "uses" not in run("secret", "p", "ssh_password", "--stdin", input="x").output
    finally:
        there.stop()


@pytest.mark.parametrize(
    ("question", "typed", "value"),
    [
        (Question(Kind.PROMPT, "h", "Code:", echo=True), ["123"], "123"),
        (Question(Kind.PASSWORD, "h", "Password of h", wrong=True), [], "secret"),
        (Question(Kind.PASSPHRASE, "h", "Passphrase of k", can_remember=True), ["n"], "secret"),
    ],
)
async def test_the_terminal_asker(monkeypatch, question, typed, value):
    lines = list(typed)

    async def read(prompt, hidden=False):
        return "secret" if hidden else lines.pop(0)

    monkeypatch.setattr(ask, "_read", read)
    answer = await ask.terminal_asker(question)
    assert answer.value == value and not answer.remember and not lines


async def test_an_unanswerable_question_is_none(monkeypatch):
    async def closed(prompt, hidden=False):
        return None

    monkeypatch.setattr(ask, "_read", closed)
    assert await ask.terminal_asker(Question(Kind.PASSWORD, "h", "Password")) is None


def test_exec_goes_through_the_tunnel(home, there, monkeypatch):
    from prehole.cli import execute
    from prehole.tunnel import TunnelPool

    order = []
    stop, run_ = TunnelPool.stop_asking, execute._run

    def stopped(pool):
        order.append("no more questions")
        stop(pool)

    async def ran(command, env):
        order.append("command")
        return await run_(command, env)

    monkeypatch.setattr(TunnelPool, "stop_asking", stopped)
    monkeypatch.setattr(execute, "_run", ran)
    trust(home, there)
    run("add", there.url, "--name", "p", "--via", there.via, "--no-probe", "--no-local-auth")
    fetch = (
        "import os, urllib.request as u; o = u.build_opener(u.ProxyHandler({}));"
        "assert o.open(os.environ['PREHOLE_URL'] + '/x').read() == b'answered /x'"
    )
    run("exec", "p", "--quiet", "--", sys.executable, "-c", fetch)
    assert there.ssh.requested
    assert order == ["no more questions", "command"]

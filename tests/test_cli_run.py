"""The commands that run proxies or talk to a provider, over real sockets."""

from __future__ import annotations

import json
import os
import queue
import shutil
import signal
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from typer.testing import CliRunner

from prehole.cli.app import app
from prehole.cli.execute import _environment
from prehole.cli.serve import client_env
from prehole.paths import Home
from prehole.secrets import Token
from prehole.store import Store

runner = CliRunner()
posix = pytest.mark.skipif(os.name != "posix", reason="signals and shells")
PREHOLE = [sys.executable, "-m", "prehole"]
# what a tool does with the variables prehole gives it
CLIENT = """
import base64, os, sys, urllib.request, urllib.error
url = os.environ["PREHOLE_URL"] + (sys.argv[1] if len(sys.argv) > 1 else "/hello")
pair = f"{os.environ['PREHOLE_USER']}:{os.environ['PREHOLE_PASSWORD']}".encode()
request = urllib.request.Request(url, method=sys.argv[2] if len(sys.argv) > 2 else "GET")
request.add_header("Authorization", "Basic " + base64.b64encode(pair).decode())
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    print(opener.open(request, timeout=10).read().decode())
except urllib.error.HTTPError as error:
    print(error.code)
"""


class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"from the backend"
        if self.path.startswith("/.well-known/openid-configuration"):
            base = f"http://{self.headers['Host']}"
            body = json.dumps(
                {
                    "issuer": base,
                    "authorization_endpoint": f"{base}/auth",
                    "token_endpoint": f"{base}/token",
                }
            ).encode()
        self._send(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._send(json.dumps({"access_token": "the-token", "expires_in": 60}).encode())

    def _send(self, body: bytes):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


@pytest.fixture
def backend():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Backend)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch) -> Home:
    monkeypatch.setenv("PREHOLE_HOME", str(tmp_path / "home"))
    return Home.default()


def cli(*args: str, **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*PREHOLE, *args], capture_output=True, encoding="utf-8", timeout=30, **kwargs
    )


def add(url: str, *extra: str, port: int = 0) -> None:
    result = cli("add", url, "--name", "p", "--no-probe", "--port", str(port), *extra)
    assert result.returncode == 0, result.stderr


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Running:
    """A `prehole` process whose output can be waited for, line by line."""

    def __init__(self, *args: str) -> None:
        pipe = subprocess.PIPE
        self.process = subprocess.Popen(
            [*PREHOLE, *args], stdin=pipe, stdout=pipe, stderr=pipe, encoding="utf-8"
        )
        self.out: queue.Queue[str] = queue.Queue()
        self.err: queue.Queue[str] = queue.Queue()
        for stream, lines in ((self.process.stdout, self.out), (self.process.stderr, self.err)):
            threading.Thread(target=self._read, args=(stream, lines), daemon=True).start()

    @staticmethod
    def _read(stream, lines) -> None:
        for line in stream:
            lines.put(line)

    def until(self, lines: queue.Queue[str], text: str) -> str:
        seen = []
        while True:
            try:
                seen.append(lines.get(timeout=20))
            except queue.Empty:
                raise AssertionError(f"no {text!r} in {seen}") from None
            if text in seen[-1]:
                return seen[-1]

    def stop(self, sig: int = signal.SIGINT) -> int:
        self.process.send_signal(sig)
        return self.process.wait(20)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()


def test_exec_runs_beside_a_proxy(backend, home):
    add(backend)
    result = cli("exec", "p", "--", sys.executable, "-c", CLIENT)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "from the backend\n"
    assert result.stderr == "prehole: 1 request, 1 GET\n"
    assert not home.run_file("p").exists()


def test_commands_side_by_side_do_not_share_a_proxy(backend):
    add(backend, port=free_port())
    outer = f"import subprocess\nsubprocess.run([{PREHOLE[0]!r}, *{PREHOLE[1:]!r}, 'exec', 'p',"
    outer += f" '--', {sys.executable!r}, '-c', {CLIENT!r}], check=True)\n"
    result = cli("exec", "p", "--", sys.executable, "-c", outer + CLIENT)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "from the backend\n" * 2
    assert result.stderr == "prehole: 1 request, 1 GET\n" * 2


def test_exec_counts_shows_and_passes_the_exit_code(backend):
    add(backend, "--read-only")
    script = CLIENT + "\nsys.argv = ['', '/w', 'POST']\n" + CLIENT + "\nsys.exit(7)"
    result = cli("exec", "--show", "--", sys.executable, "-c", script)
    assert result.returncode == 7
    assert "/hello" in result.stderr and "denied: read-only" in result.stderr
    assert "2 requests" in result.stderr and "1 denied" in result.stderr
    quiet = cli("exec", "-q", "p", "--", sys.executable, "-c", "print(1)")
    assert (quiet.stdout, quiet.stderr) == ("1\n", "")


def test_exec_mistakes(backend):
    add(backend)
    missing = cli("exec", "p", "--", "no-such-program-here")
    assert missing.returncode == 127 and "command not found" in missing.stderr
    assert cli("exec", "p").returncode == 2
    assert cli("exec", "p", "extra", "--", "true").returncode == 2


@posix
@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_exec_passes_signals_on(backend, sig):
    add(backend)
    script = (
        "import signal, sys, time\n"
        f"signal.signal({int(sig)}, lambda *_: sys.exit(5))\n"
        # short sleeps: Python can miss a signal that comes just as a long one begins
        "print('ready', flush=True)\nfor _ in range(600): time.sleep(0.05)\n"
    )
    # its own session: no terminal that would have delivered the signal to the child already
    with Running("exec", "p", "--", sys.executable, "-c", script) as running:
        running.until(running.out, "ready")
        assert running.stop(sig) == 5


@posix
def test_up_prints_requests_and_stops_cleanly(backend, home):
    port = free_port()
    add(backend, port=port)
    with Running("up") as up:
        up.until(up.err, "Ctrl-C")
        assert f"http://127.0.0.1:{port}" in up.until(up.out, "p  ")
        state = json.loads(cli("status", "--json").stdout)[0]
        assert state["running"] and state["pid"] == up.process.pid

        env = cli("env", "p", "--shell", "bash")
        assert env.returncode == 0 and not env.stderr
        fetched = subprocess.run(
            [
                "bash",
                "-c",
                'eval "$1"; "$2" -c "$3" /via-env',
                "-",
                env.stdout,
                sys.executable,
                CLIENT,
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert fetched.stdout == "from the backend\n", fetched.stderr
        line = up.until(up.out, "/via-env")
        assert "GET" in line and "200" in line

        reused = cli("exec", "p", "--", sys.executable, "-c", CLIENT)
        assert reused.stdout == "from the backend\n"
        assert f"already running (pid {up.process.pid})" in reused.stderr
        assert up.stop() == 0
    assert not home.run_file("p").exists()


@posix
def test_up_json(backend):
    port = free_port()
    add(backend, port=port)
    with Running("up", "p", "--json") as up:
        up.until(up.err, "Ctrl-C")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with pytest.raises(urllib.error.HTTPError):
            opener.open(f"http://127.0.0.1:{port}/x", timeout=10)
        data = json.loads(up.until(up.out, "{"))
        assert data["status"] == 401 and data["verdict"] == "unauthorized"
        assert data["target"] == "/x" and data["profile"] == "p"
        assert up.stop(signal.SIGTERM) == 0


def test_up_with_nothing_to_run():
    result = cli("up")
    assert result.returncode == 1 and "nothing to run" in result.stderr


@posix
def test_env_quotes_for_every_shell(backend, home):
    add(backend, port=free_port())
    nasty = "a'b\"c $(echo no) `id` \\ {user}"
    assert cli("set", "p", f"client.env.NASTY={nasty}").returncode == 0
    user = Store(home).secrets("p").local_user
    expected = nasty.replace("{user}", user)
    for shell in ("bash", "zsh"):
        out = cli("env", "p", "--shell", shell).stdout
        if binary := shutil.which(shell):
            got = subprocess.run(
                [binary, "-c", 'eval "$1"; printf %s "$NASTY"', "-", out],
                capture_output=True,
                text=True,
            )
            assert got.stdout == expected
    assert "set -gx NASTY 'a\\'b" in cli("env", "p", "--shell", "fish").stdout
    assert "$env:NASTY = 'a''b" in cli("env", "p", "--shell", "powershell").stdout
    assert 'NASTY="a\'b\\"c \\$(echo' in cli("env", "p", "--shell", "dotenv").stdout
    assert "not running yet" in cli("env", "p").stderr


def test_env_refuses_a_bad_name_and_a_random_port(backend, home):
    add(backend)
    assert "picks its port" in cli("env").stderr
    profile = Store(home).load("p")
    profile.listen.port = free_port()
    profile.client.env = {"X;rm -rf ~": "1"}
    Store(home).save("p", profile)
    result = cli("env")
    assert result.returncode == 1 and not result.stdout


def invoke(*args: str, **kwargs):
    result = runner.invoke(app, list(args), **kwargs)
    assert result.exit_code == 0, f"{result.output!r} {result.exception!r}"
    return result


def test_login_through_a_browser(backend, home, monkeypatch):
    add(backend, "--oidc-issuer", backend, "--login-port", "0")
    assert "sign-in" in invoke("token").output

    def browser(url: str) -> bool:
        query = parse_qs(urlsplit(url).query)
        back = urlencode({"code": "c", "state": query["state"][0]})
        threading.Thread(
            target=urllib.request.urlopen, args=(f"{query['redirect_uri'][0]}?{back}",)
        ).start()
        return True

    monkeypatch.setattr("webbrowser.open", browser)
    monkeypatch.setattr("prehole.cli.auth.lines", asyncio_queue)
    # openid would need an id_token with the nonce
    invoke("set", "p", "oauth.scopes=email")
    out = invoke("login").output
    assert f"{backend}/auth?" in out and "Signed in to p" in out
    token = Store(home).secrets("p").token
    assert token and token.access_token == "the-token"
    revealed = invoke("token", "--reveal")
    assert revealed.stdout == "the-token\n" and "real credential" in revealed.stderr
    state = json.loads(invoke("token", "--json").output)
    assert state["state"] == "ready" and "the-token" not in json.dumps(state)
    assert "expires" in invoke("token").output
    assert "Signed out of p" in invoke("logout").output
    assert Store(home).secrets("p").token is None


def asyncio_queue():
    import asyncio

    return asyncio.Queue(), lambda: None


@posix
def test_login_with_a_pasted_address(backend, home):
    add(backend, "--oidc-issuer", backend, "--login-port", "0", "--scope", "email")
    with Running("login", "p", "--no-browser") as login:
        address = login.until(login.out, "/auth?").strip()
        query = parse_qs(urlsplit(address).query)
        assert query["redirect_uri"][0].startswith("http://127.0.0.1:")
        back = urlencode({"code": "c", "state": query["state"][0]})
        login.process.stdin.write(f"not it\n{query['redirect_uri'][0]}?{back}\n")
        login.process.stdin.flush()
        login.until(login.err, "paste all of the address")
        login.until(login.out, "Signed in to p")
        assert login.process.wait(20) == 0
    assert isinstance(Store(home).secrets("p").token, Token)


SEEN = "import json, os; print(json.dumps(dict(os.environ)))"


def exec_environment(program: str = sys.executable, **mine: str) -> dict[str, str]:
    clean = {k: v for k, v in os.environ.items() if not k.upper().endswith("_PROXY")}
    done = cli("exec", "gh", "-q", "--", program, "-c", SEEN, env={**clean, **mine})
    assert done.returncode == 0, done.stderr
    return {k.upper() if os.name == "nt" else k: v for k, v in json.loads(done.stdout).items()}


def tool_environment(store: Store, **mine: str) -> dict[str, str]:
    """What `prehole exec gh -- gh` gives the real gh, without needing one."""
    profile, url = store.load("gh"), f"http://127.0.0.1:{store.load('gh').listen.port}"
    clean = {k: v for k, v in os.environ.items() if not k.upper().endswith("_PROXY")}
    with mock.patch.dict(os.environ, {**clean, **mine}, clear=True):
        client = client_env(store, "gh", profile, url)
        env = _environment(client, profile, "/usr/bin/gh", url)
    return {k.upper() if os.name == "nt" else k: v for k, v in env.items()}


def test_exec_makes_prehole_the_tools_http_proxy(backend, home):
    added = cli(
        "add", backend, "--name", "gh", "--recipe", "github", "--secret-stdin", "--no-probe",
        "--port", str(free_port()), input="REAL\n",
    )  # fmt: skip
    assert added.returncode == 0, added.stderr
    env = tool_environment(
        Store(home),
        NO_PROXY="localhost,.localhost,*.github.localhost:80,corp.example",
        HTTPS_PROXY="http://corp.example:1",
        http_proxy="http://corp.example:2",
        GH_TOKEN="my-own",
    )
    key = Store(home).secrets("gh").local_key
    url = env["PREHOLE_URL"]
    assert env["HTTP_PROXY"] == url and env.get("http_proxy", url) == url
    assert env["GH_HOST"] == "github.localhost" and env["GH_TOKEN"] == key
    assert env["HTTPS_PROXY"] == "http://corp.example:1"
    # "localhost" would also cover *.localhost, and send gh past prehole
    assert env["NO_PROXY"] == "corp.example,127.0.0.1,::1"
    everything = tool_environment(Store(home), NO_PROXY="*", HTTPS_PROXY="http://corp.example:1")
    assert "HTTPS_PROXY" not in everything and everything["NO_PROXY"] == "127.0.0.1,::1"
    # another program must still reach its own servers, and never gets the person's own token
    other = exec_environment(GH_TOKEN="my-own", NO_PROXY="corp.example")
    assert not {"HTTP_PROXY", "http_proxy", "GH_HOST", "GH_TOKEN"} & other.keys()
    assert other["GITHUB_TOKEN"] == key and "my-own" not in other.values()
    # a variable that was emptied stays away, whatever the person's shell has

    def empty(profile):
        profile.client.env["GITHUB_TOKEN"] = ""
        return profile

    Store(home).update("gh", empty)
    assert "GITHUB_TOKEN" not in exec_environment(GITHUB_TOKEN="my-own")
    # none of it is for a person's own shell
    shell = cli("env", "gh", "--shell", "bash").stdout
    assert "GH_ENTERPRISE_TOKEN" in shell
    assert not any(n in shell for n in ("HTTP_PROXY", "GH_HOST", "GH_TOKEN="))

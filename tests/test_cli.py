"""The commands that only read and write files."""

from __future__ import annotations

import io
import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from typer.main import get_command
from typer.testing import CliRunner

from prehole.cli import common
from prehole.cli.app import app
from prehole.cli.serve import env
from prehole.engine.listen import write_run_file
from prehole.paths import Home
from prehole.shell import Shell
from prehole.store import Store

runner = CliRunner()


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch) -> Home:
    monkeypatch.setenv("PREHOLE_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    return Home.default()


def run(*args: str, code: int = 0, **kwargs):
    result = runner.invoke(app, list(args), **kwargs)
    assert result.exit_code == code, f"{args}: {result.output!r} {result.exception!r}"
    return result


def add(name: str = "api", *extra: str) -> str:
    run("add", "https://api.example.com", "--name", name, "--no-probe", *extra)
    return name


def test_every_command_has_help():
    group = get_command(app)
    for name in group.commands:  # ty: ignore[missing-attribute]
        assert run(name, "--help").output.startswith("Usage:")


def test_add_ls_show(home):
    out = run("add", "api.example.com", "--name", "My API", "--no-probe").output
    assert "Added my-api" in out and "prehole exec my-api" in out
    listed = run("ls").output
    assert "my-api" in listed and "https://api.example.com" in listed and "\x1b" not in listed
    data = json.loads(run("list", "--json").output)
    assert data[0]["slug"] == "my-api" and data[0]["running"] is False
    secrets = Store(home).secrets("my-api")
    for command in (("show",), ("show", "--json"), ("status", "--json"), ("ls",)):
        out = run(*command).output
        assert secrets.local_password not in out and secrets.local_key not in out
    assert json.loads(run("status", "--json").output)[0]["auth"]["state"] == "none"


def test_bare_prehole_without_a_terminal_lists():
    result = run()
    assert "No proxies yet" in result.output
    assert run("--version").output.startswith("prehole ")


def test_errors_are_one_line(home):
    result = run("show", code=1)
    assert result.stderr == "prehole: there are no proxies yet: prehole add <url>\n"
    add("one")
    add("two")
    assert run("show", code=2).stderr == "prehole: say which one: one, two\n"
    assert "no profile called" in run("show", "zzz", code=1).stderr
    assert run("show", "--wat", code=2).stderr.startswith("prehole: ")
    assert run("nope", code=2).stderr.count("\n") == 1
    home.profile_file("one").write_text("url = [")
    assert "not valid TOML" in run("show", "one", code=1).stderr
    assert "not valid TOML" in run("ls").output


def test_secrets_never_come_from_arguments(home):
    add("h", "--header", "X-Thing: 1")
    result = run(
        "add",
        "https://x.example.com",
        "--header",
        "Authorization: Bearer abc",
        "--no-probe",
        code=1,
    )
    assert "abc" not in result.stderr and "{secret:NAME}" in result.stderr
    result = run("set", "h", "headers.set.X-Api-Key=abc123", code=1)
    assert "abc123" not in result.output + result.stderr


@pytest.mark.parametrize(
    ("args", "stdin", "key", "header"),
    [
        (["--bearer"], "tok-123\n", "token", "Authorization"),
        (["--api-key-header", "X-Key"], "tok-123\n", "api_key", "X-Key"),
        (["--basic"], "me:pw\n", "basic", "Authorization"),
        (["--recipe", "openai"], "sk-1\n", "api_key", "Authorization"),
    ],
)
def test_add_with_a_secret_on_stdin(home, args, stdin, key, header):
    run(
        "add",
        "https://api.example.com",
        "--name",
        "s",
        "--no-probe",
        "--secret-stdin",
        *args,
        input=stdin,
    )
    store = Store(home)
    assert f"{{secret:{key}}}" in store.load("s").headers.set[header]
    expected = "bWU6cHc=" if key == "basic" else stdin.strip()
    assert store.secrets("s").values[key] == expected
    assert expected not in run("show", "s").output


def test_add_options(home):
    add(
        "o",
        "--port",
        "0",
        "--read-only",
        "--deny",
        "DELETE /**",
        "--allow",
        "/v1/**",
        "--no-local-auth",
        "--insecure",
        "--https",
        "--oidc-issuer",
        "https://id.example.com",
        "--client-id",
        "cli",
        "--scope",
        "openid",
        "--scope",
        "email",
        "--login-port",
        "9999",
    )
    p = Store(home).load("o")
    assert p.listen.port == 0 and p.listen.https and p.policy.read_only
    assert p.policy.deny == ["DELETE /**"] and p.policy.allow == ["/v1/**"]
    assert p.local_auth.mode == "none" and not p.backend.verify_tls
    assert p.oauth and p.oauth.client_id == "cli" and p.oauth.scopes == ["openid", "email"]
    assert p.oauth.redirect_port == 9999
    assert "bad" in run("add", "https://a.example.com", "--deny", "bad", code=1).stderr
    assert "oidc-issuer" in run("add", "https://a.example.com", "--recipe", "oidc",
                                "--no-probe", code=1).stderr  # fmt: skip
    assert "which API" in run("add", code=1).stderr


def test_add_asks(home, monkeypatch):
    monkeypatch.setattr("prehole.cli.add.interactive", lambda: True)
    out = run("add", "--no-probe", input="bearer\nhttps://api.example.com\nasked\nsekret-9\n")
    assert "sekret-9" not in out.output
    assert Store(home).secrets("asked").values["token"] == "sekret-9"


@pytest.fixture
def challenge_server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(401)
            self.send_header("WWW-Authenticate", "Bearer")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_add_probes_and_proposes(home, monkeypatch, challenge_server):
    result = run("add", challenge_server, "--name", "quiet", "-y")
    assert "--bearer" in result.stderr
    assert not Store(home).load("quiet").headers.set
    monkeypatch.setattr("prehole.cli.add.interactive", lambda: True)
    run("add", challenge_server, "--name", "asked", input="y\nabcd-token\n")
    assert Store(home).secrets("asked").values["token"] == "abcd-token"


def test_manage(home):
    add("one")
    run("disable")
    assert not Store(home).load("one").enabled
    run("enable", "on")
    run("cp", "one", "two")
    run("rename", "two", "Second")
    assert Store(home).load("two").name == "Second"
    assert "-y" in run("rm", "two", code=2).stderr
    run("rm", "two", "-y", "--logs")
    assert Store(home).slugs() == ["one"]


def test_rules(home):
    add("r")
    run("deny", "r", "DELETE /api/**")
    run("allow", "GET,POST /api/**")  # the only profile, so no name
    assert Store(home).load("r").policy.allow == ["GET,POST /api/**"]
    assert run("test", "r", "GET", "/api/x?q=1").output.startswith("allowed")
    assert "DELETE /api/**" in run("test", "DELETE", "/api/x", code=1).output
    assert run("test", "r", "GET", "/api/../x", code=1).output.startswith("denied")
    run("read-only", "r", "on")
    assert "read-only" in run("test", "r", "POST", "/api/x", code=1).output
    run("read-only", "off")
    run("deny", "r", "--remove", "DELETE /api/**")
    assert "deny" not in run("rules", "r").output
    assert "unknown method" in run("deny", "r", "FETCH /x", code=1).stderr
    run("read-only", "r", "maybe", code=2)


def test_set_get_edit(home, monkeypatch, tmp_path):
    add("s")
    run("set", "s", "listen.port=8123", "policy.read_only=on", "policy.deny=GET,PUT /a,/b")
    run("set", "policy.deny+=/c", "client.env.BASE={url}", "oauth.issuer=https://id.example.com")
    p = Store(home).load("s")
    assert p.listen.port == 8123 and p.policy.read_only and p.oauth
    assert p.policy.deny == ["GET,PUT /a", "/b", "/c"] and p.client.env == {"BASE": "{url}"}
    assert run("get", "s", "listen.port").output == "8123\n"
    assert run("get", "policy.read_only").output == "true\n"
    run("set", "s", "oauth=none", "client.env.BASE=")
    assert Store(home).load("s").oauth is None
    assert "listen.port" in run("set", "s", "listen.port=many", code=1).stderr
    assert "not a setting" in run("set", "s", "listen.nope=1", code=1).stderr
    assert "rule" in run("set", "s", "policy.deny=what", code=1).stderr
    assert "no setting" in run("get", "s", "a.b", code=1).stderr

    editor = tmp_path / "editor.py"
    editor.write_text(
        "import sys, pathlib\np = pathlib.Path(sys.argv[2])\n"
        "p.write_text(p.read_text() + sys.argv[1].replace('~', chr(10)))\n"
    )
    before = home.profile_file("s").read_text()
    monkeypatch.setenv("VISUAL", f"{sys.executable} {editor} nonsense[")
    assert "unchanged" in run("edit", "s", code=1).stderr
    assert home.profile_file("s").read_text() == before
    monkeypatch.setenv("VISUAL", f"{sys.executable} {editor} #kept~")
    run("edit", "s")
    assert home.profile_file("s").read_text().endswith("#kept\n")
    assert not list(home.profiles.glob(".edit-*"))


def test_creds_and_secret(home):
    add("c", "--header", "X-Api-Key: {secret:api_key}")
    store = Store(home)
    old = store.secrets("c")
    assert old.local_password in run("creds").output
    run("creds", "c", "--rotate", "--user", "me")
    assert store.secrets("c").local_password != old.local_password
    assert store.secrets("c").local_user == "me"
    run("creds", "c", "--password-stdin", input="chosen\n")
    assert json.loads(run("creds", "c", "--json").output)["password"] == "chosen"

    assert "api_key" in run("show", "c").output  # reported missing
    run("secret", "c", "api_key", "--stdin", input="k-1\n")
    run("secret", "client_secret", "--stdin", input="cs-1\n")
    assert store.secrets("c").values == {"api_key": "k-1"}
    assert store.secrets("c").client_secret == "cs-1"
    run("secret", "c", "api_key", "--unset")
    assert store.secrets("c").values == {}
    assert "--stdin" in run("secret", "c", "api_key", code=2).stderr


def test_export_share_import(home, tmp_path):
    add("e", "--deny", "DELETE /**", "--header", "X-Api-Key: {secret:api_key}")
    run("secret", "e", "api_key", "--stdin", input="very-secret\n")
    target = tmp_path / "e.toml"
    run("export", "e", "-o", str(target))
    link = run("share", "e").stdout.strip()
    assert link.startswith("prehole:") and "very-secret" not in target.read_text()
    assert "-y" in run("import", str(target), code=2).stderr
    out = run("import", str(target), "-y").output
    assert "Added e-2" in out and "prehole secret e-2 api_key" in out
    run("import", link, "-y")
    run("import", "-", "-y", input=target.read_text())
    ports = [p.listen.port for p in Store(home).load_all()[0].values()]
    assert len(ports) == len(set(ports)) == 4
    assert "not a file" in run("import", "nothing.toml", code=1).stderr


def test_import_warns_and_asks(home, monkeypatch, tmp_path):
    monkeypatch.setattr("prehole.cli.profiles.interactive", lambda: True)
    shared = tmp_path / "w.toml"
    shared.write_text('name = "w"\nurl = "http://far.example.com"\n')
    result = run("import", str(shared), input="n\n", code=130)
    assert "unencrypted" in result.output and Store(home).slugs() == []


def test_logs_certs_path_recipes(home, tmp_path):
    add("l")
    assert "Nothing logged" in run("logs").stderr
    home.log_dir("l").mkdir(parents=True)
    line = '127.0.0.1 - u [22/Dec/2026:10:00:0{} +0000] "GET /{} HTTP/1.1" 200 5 "-" "-" 1200 {}\n'
    (home.log_dir("l") / "2026-12-22.log").write_text(
        line.format(1, "ok", "forwarded") + line.format(2, "no", "denied")
    )
    out = run("logs", "l").output
    assert "/ok" in out and "/no" in out
    assert "/ok" not in run("logs", "l", "--denied").output
    assert "/ok" not in run("logs", "l", "-n", "1", "--day", "2026-12-22").output
    assert run("logs", "l", "-n", "0").output == ""
    assert "date" in run("logs", "--day", "soon", code=1).stderr
    assert "logging.bodies" in run("logs", "--har", code=1).stderr
    assert run("logs", "--path").output.strip() == str(home.log_dir("l"))

    assert "certs new" in run("certs").stderr
    run("certs", "new", "lan", "--host", "box.local")
    assert "box.local" in run("certs").output
    assert run("path").output.strip() == str(home.root)
    assert "l.toml" in run("path", "l").output
    assert "prefect" in run("recipes").output


def test_no_sign_in_commands_without_oauth(home):
    add("n")
    assert "no sign-in" in run("login", code=1).stderr
    assert "no sign-in" in run("token", code=1).stderr
    assert "not signed in" in run("logout").output


def test_colour_only_on_a_terminal(home, monkeypatch):
    add("c")
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert "\x1b[" in run("ls").output
    monkeypatch.setenv("NO_COLOR", "1")
    assert not re.search(r"\x1b\[[0-9;]*3[0-9]", run("ls").output)


def test_names_are_made_safe_to_print():
    assert common.printable("a\x1b[2Jb") == "a�[2Jb"


def test_logs_clear(home):
    add("l")
    assert "No logs to clear" in run("logs", "l", "--clear").stderr
    folder = home.log_dir("l")
    folder.mkdir(parents=True)
    (folder / "2026-12-22.log").write_text("x\n")
    assert "add -y" in run("logs", "l", "--clear", code=2).stderr
    assert "goes alone" in run("logs", "l", "--clear", "--har", code=2).stderr
    assert "goes with --clear" in run("logs", "l", "--yes", code=2).stderr
    write_run_file(home, "l", "http://127.0.0.1:9")  # as when another prehole runs it
    assert "Cleared 1 log file of l." in run("logs", "l", "--clear", "--yes").output
    assert not (folder / "2026-12-22.log").exists()


def env_output(monkeypatch, *args: str) -> bytes:
    """What `prehole env` writes, to a stdout that ends lines as Windows does."""
    written = io.BytesIO()
    stream = io.TextIOWrapper(written, encoding="utf-8", newline="\r\n")
    monkeypatch.setattr(sys, "stdout", stream)
    try:
        env(*args)
        stream.flush()
    finally:
        monkeypatch.undo()
    return written.getvalue()


@pytest.mark.parametrize("kind", [Shell.bash, Shell.zsh, Shell.fish, Shell.dotenv, Shell.docker])
def test_env_ends_lines_as_the_other_shell_wants(home, monkeypatch, kind):
    add("api", "--port", "7799")  # a shell in WSL reads the Windows prehole
    out = env_output(monkeypatch, "api", kind)
    assert out.count(b"\n") == 3 and b"\r" not in out


def test_env_for_powershell_keeps_the_machines_line_ends(home, monkeypatch):
    add("api", "--port", "7799")
    assert b"\r\n" in env_output(monkeypatch, "api", Shell.powershell)


def test_env_for_docker_and_another_host(home):
    add("api", "--port", "7799")
    secrets = Store(home).secrets("api")
    out = run("env", "api", "--shell", "docker").stdout
    assert f"PREHOLE_PASSWORD={secrets.local_password}\n" in out and '"' not in out
    there = run("env", "api", "--shell", "bash", "--host", "host.docker.internal")
    assert "export PREHOLE_URL=http://host.docker.internal:7799\n" in there.stdout
    assert "listen.external" not in there.stderr
    assert "listen.external" in run("env", "--host", "172.20.0.1", "--shell", "bash").stderr
    six = run("env", "--host", "::1", "--shell", "docker").stdout
    assert "PREHOLE_URL=http://[::1]:7799" in six


@pytest.mark.parametrize(
    "host", ["", "a b", "h:80", "[::1]:80", "h/p", "http://h", "a\nb", "-x", "fe80::1%eth0", "é"]
)
def test_env_refuses_what_is_not_a_host(home, host):
    add("api", "--port", "7799")
    result = run("env", "--host", host, code=2)
    assert not result.stdout and "--host takes" in result.stderr


def test_env_for_docker_refuses_a_line_break_without_saying_it(home):
    add("api", "--port", "7799")
    store = Store(home)
    profile = store.load("api")
    profile.client.env = {"MY_URL": "{url}\nsecret-part"}
    store.save("api", profile)
    result = run("env", "--shell", "docker", code=1)
    assert "MY_URL holds a line break" in result.stderr and "secret-part" not in result.stderr
    assert not result.stdout


def test_a_graphql_request_depends_on_its_body(home):
    add("gh", "--recipe", "github", "--read-only")
    out = run("test", "POST", "/graphql", code=1).output
    assert "depends" in out and "only if it is a GraphQL query" in out
    url = run("test", "POST", "/graphql?query=x", code=1).output
    assert "denied" in url and "in the body" in url
    assert "GRAPHQL /graphql" in run("rules").output
    assert "only in read_only_allow" in run("deny", "GRAPHQL /graphql", code=1).stderr

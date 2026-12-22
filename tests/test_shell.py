from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from shells import BASH, FISH, POWERSHELLS

from prehole import shell
from prehole.engine.events import Bus
from prehole.engine.server import ProxyServer
from prehole.recipes import RECIPES
from prehole.secrets import Secrets
from prehole.shell import Shell
from prehole.store import Store

NASTY = [
    "plain",
    "two words",
    "it's $HOME `id` $(id) %PATH% !! \\ \\\\ \\' a\\",
    'a "quoted" word',
    "‘typographic’ “quotes” ‚‛„",
    "esc \x1b[2J bell \x07 return \r end",
    "é 漢字 🕳",
    "line one\nline two\ttab",
    "-- # ; & | < > * ? ~ {a,b} [x]",
    "$",
    "'",
]
REAL = [
    *([pytest.param(BASH, Shell.bash, id="bash")] if BASH else []),
    *([pytest.param(FISH, Shell.fish, id="fish")] if FISH else []),
    *(
        pytest.param(path, Shell.powershell, id=f"powershell{n}")
        for n, path in enumerate(POWERSHELLS)
    ),
]


@pytest.fixture
def ask(tmp_path):
    """Runs a script in a shell and returns what a program it starts was given."""
    report = tmp_path / "report.py"
    report.write_text(
        "import json, os, sys\n"
        "last = sys.argv[-1]\n"
        "sent = open(last[1:], encoding='utf-8', newline='').read() if last[0] == '@' else last\n"
        "env = {k: v for k, v in os.environ.items() if k.startswith('PH_')}\n"
        "print(json.dumps([sys.argv[1:], env, sent]))\n"
    )

    def run(path: str, kind: Shell, script: str, **env: str):
        program = f"{shell.quote(sys.executable, kind)} {shell.quote(str(report), kind)}"
        if kind is Shell.powershell:
            program = "& " + program
        file = tmp_path / ("script.ps1" if kind is Shell.powershell else "script")
        # Windows PowerShell takes a file without a byte order mark for something else than UTF-8
        powershell = kind is Shell.powershell
        file.write_text(
            script.replace("REPORT", program),
            encoding="utf-8-sig" if powershell else "utf-8",
            newline="\n",
        )
        command = [path, str(file)]
        if powershell:
            flags = ["-NoProfile", "-NonInteractive"]
            flags += ["-ExecutionPolicy", "Bypass"] if os.name == "nt" else []
            command = [path, *flags, "-File", str(file)]
        done = subprocess.run(
            command,
            capture_output=True,
            check=False,
            stdin=subprocess.DEVNULL,
            env={**os.environ, "PH_PYTHON": sys.executable, "PH_FILE": str(report), **env},
            timeout=60,
        )
        assert done.returncode == 0 and done.stdout, done.stderr.decode(errors="replace")
        return json.loads(done.stdout.decode().strip().splitlines()[-1])

    return run


@pytest.mark.parametrize(("path", "kind"), REAL)
def test_a_real_shell_reads_back_what_was_quoted(ask, path, kind):
    env = {f"PH_{n}": text for n, text in enumerate(NASTY)}
    lines = shell.assignments(env, kind)
    assert not any(c in line for line in lines for c in "\x1b\x07\r")
    given = ask(path, kind, "\n".join([*lines, "REPORT"]))[1]
    assert {name: given[name] for name in env} == env


@pytest.mark.parametrize(("path", "kind"), REAL)
@pytest.mark.parametrize("body", ["", '{"name": "it\'s 漢字", "n": [1]}', 'two "lines"\nof $text'])
def test_a_real_shell_runs_the_curl_command(ask, path, kind, body):
    user = shell.variable("PH_USER", kind)
    words = [
        "-u",
        f'"{user}:{shell.variable("PH_KEY", kind)}"',
        "-H",
        shell.quote("X: a 'b' $c", kind),
    ]
    command = shell.curl([*words, shell.quote("http://h/a?b=1&c=$(id)", kind)], body, kind)
    command = command.replace("curl.exe" if kind is Shell.powershell else "curl", "REPORT", 1)
    argv, _, sent = ask(path, kind, command, PH_USER="me", PH_KEY="se cret")
    assert argv[:5] == ["-u", "me:se cret", "-H", "X: a 'b' $c", "http://h/a?b=1&c=$(id)"]
    if body:
        assert sent == body
    else:
        assert len(argv) == 5


@pytest.mark.parametrize(("path", "kind"), REAL)
def test_a_command_for_exec_expands_the_variables_inside(ask, path, kind):
    user, key, python, file = (
        shell.variable(f"PH_{name}", kind) for name in ("USER", "KEY", "PYTHON", "FILE")
    )
    if kind is Shell.powershell:
        line = shell.run_in(f"& {python} {file} -u {user}:{key} -H ('X: ' + {key}) {user}/", kind)
        line = line.replace("powershell", f"& {shell.quote(path, kind)} -NoProfile", 1)
    else:
        line = shell.run_in(f'"{python}" "{file}" -u "{user}:{key}" -H "X: {key}" "{user}/"', kind)
    argv = ask(path, kind, line, PH_USER="me", PH_KEY="secret")[0]
    assert argv == ["-u", "me:secret", "-H", "X: secret", "me/"]


def test_which_shell():
    assert shell.current({"SHELL": "/usr/bin/fish"}, "posix") is Shell.fish
    assert shell.current({"SHELL": "/bin/zsh"}, "nt") is Shell.zsh
    assert shell.current({"SHELL": r"C:\Program Files\Git\usr\bin\bash.exe"}, "nt") is Shell.bash
    assert shell.current({}, "nt") is Shell.powershell
    assert shell.current({"SHELL": "/bin/tcsh"}, "posix") is Shell.bash
    assert shell.current({"SHELL": "/usr/bin/pwsh"}, "posix") is Shell.powershell


def test_names_no_shell_can_hold_are_left_out():
    assert shell.assignments({"A;id": "1", "GOOD": "2"}, Shell.bash) == ["export GOOD=2"]


# -- the lines the connect tab offers, typed into real shells against a real proxy -------------

ZSH = shutil.which("zsh")
GH = shutil.which("gh")
TYPED = [*REAL, *([pytest.param(ZSH, Shell.zsh, id="zsh")] if ZSH else [])]


@pytest.fixture
async def offered(backend, home, tmp_path):
    """A running proxy, and a way to type lines into a shell beside it."""
    servers: list[ProxyServer] = []

    async def make(key: str, **fields):
        store = Store(home)
        profile = RECIPES[key].build(backend.url)
        profile.name = "my-api"
        profile.local_auth = profile.local_auth.model_copy(update=fields)
        # a port of its own on every start: tests run side by side
        slug = store.create(profile, Secrets.generate(), assign_port=False)
        if prompts := RECIPES[key].secret_prompts:
            store.update_secrets(slug, lambda x: x.values.update({prompts[0].name: "REAL"}))
        server = ProxyServer(slug, store.load(slug), store.secrets(slug), home, Bus())
        await server.start()
        assert not server.error, server.error
        servers.append(server)
        return slug, server

    def environment() -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.upper().endswith("_PROXY")}
        for name in ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GH_HOST"):
            env.pop(name, None)
        (tmp_path / "gh").mkdir(exist_ok=True)
        # `prehole` as installed beside this Python, and a gh that knows of no account
        env["PATH"] = os.pathsep.join([str(Path(sys.executable).parent), env["PATH"]])
        env |= {"PREHOLE_HOME": str(home.root), "GH_CONFIG_DIR": str(tmp_path / "gh")}
        return env

    async def typed(path: str, kind: Shell, *lines: str) -> str:
        powershell = kind is Shell.powershell
        file = tmp_path / ("typed.ps1" if powershell else "typed")
        file.write_text(
            "\n".join(lines) + "\n", encoding="utf-8-sig" if powershell else "utf-8", newline="\n"
        )
        flags = ["-NoProfile", "-NonInteractive", "-File"] if powershell else []
        if powershell and os.name == "nt":
            flags[2:2] = ["-ExecutionPolicy", "Bypass"]
        done = await asyncio.to_thread(
            subprocess.run,
            [path, *flags, str(file)],
            capture_output=True,
            check=False,
            stdin=subprocess.DEVNULL,
            env=environment(),
            timeout=90,
        )
        assert done.returncode == 0, done.stderr.decode(errors="replace")
        return done.stdout.decode(errors="replace")

    yield make, typed
    for server in servers:
        await server.stop()


@pytest.mark.parametrize(("path", "kind"), TYPED)
@pytest.mark.parametrize("mode", ["basic", "header"])
async def test_set_them_all_then_curl(offered, backend, path, kind, mode):
    if not shutil.which("curl"):
        pytest.skip("no curl")
    make, typed = offered
    slug, _ = await make("custom", mode=mode, header="X-Od`d$")
    lines = (
        shell.set_all(slug, kind, Shell.dotenv),
        shell.curl_line(mode, "X-Od`d$", kind),
    )
    if kind is Shell.powershell and os.name != "nt":
        lines = (lines[0], lines[1].replace("curl.exe", "curl"))  # the name it has elsewhere
    await typed(path, kind, *lines)
    assert backend.seen[-1]["target"] == "/"


@pytest.mark.skipif(not GH, reason="no gh")
@pytest.mark.parametrize(("path", "kind"), TYPED)
async def test_the_github_lines_with_the_real_gh(offered, backend, path, kind):
    make, typed = offered
    slug, server = await make("github")
    recipe = RECIPES["github"]
    await typed(
        path,
        kind,
        shell.set_all(slug, kind, Shell.dotenv),
        shell.tool_line(recipe.example, kind),
    )
    assert backend.seen[-1]["target"] == "/user"
    assert ["Authorization", "Bearer REAL"] in backend.seen[-1]["headers"]
    # in one go, with a proxy of its own: the running one has to be out of the way
    await server.stop()
    backend.seen.clear()
    await typed(path, kind, shell.exec_line(slug, ["gh", "api", "user"], kind))
    assert backend.seen[-1]["target"] == "/user"
    assert ["Authorization", "Bearer REAL"] in backend.seen[-1]["headers"]


@pytest.mark.parametrize(("path", "kind"), TYPED)
@pytest.mark.parametrize("key", ["openai", "anthropic", "prefect", "github"])
def test_a_recipes_words_arrive_as_written(ask, path, kind, key):
    program, *words = RECIPES[key].exec_example
    line = shell.exec_line("my-api", RECIPES[key].exec_example, kind)
    if program == "python" and kind is not Shell.powershell and os.name != "nt":
        program = "python3"
    before, _, after = line.partition(f" -- {program} ")
    assert before == f"{shell.program(kind)} exec my-api"
    report = "REPORT " + after
    assert ask(path, kind, report)[0] == words


def test_the_line_that_sets_everything(monkeypatch):
    monkeypatch.setattr(shell.set_all, "__defaults__", ("posix",))
    assert shell.set_all("gh", Shell.bash, Shell.bash) == 'eval "$(prehole env gh)"'
    assert shell.set_all("gh", Shell.bash, Shell.zsh) == 'eval "$(prehole env gh)"'
    assert shell.set_all("gh", Shell.bash, Shell.powershell) == (
        'eval "$(prehole env gh --shell bash)"'
    )
    assert shell.set_all("gh", Shell.fish, Shell.fish) == "prehole env gh | source"
    assert shell.set_all("gh", Shell.powershell, Shell.powershell) == (
        "prehole env gh | Out-String | Invoke-Expression"
    )
    assert "a;b" not in shell.set_all("a;b", Shell.bash, Shell.bash).replace("'a;b'", "")


def test_the_tool_lines():
    example = RECIPES["github"].example
    assert shell.tool_line(example, Shell.bash) == 'gh api "$GITHUB_API_URL/user"'
    assert shell.tool_line(example, Shell.fish) == 'gh api "$GITHUB_API_URL/user"'
    assert shell.tool_line(example, Shell.powershell) == 'gh api "${env:GITHUB_API_URL}/user"'
    assert shell.tool_line("python -c 1", Shell.bash) == "python3 -c 1"
    assert shell.tool_line("python -c 1", Shell.powershell) == "python -c 1"


def test_exec_says_python3_where_there_may_be_no_python():
    words = RECIPES["openai"].exec_example
    assert " -- python3 -c " in shell.exec_line("o", words, Shell.bash, "posix")
    assert " -- python '-c' " in shell.exec_line("o", words, Shell.powershell, "nt")
    # from WSL or Git Bash it is Windows that runs it
    assert " -- python -c " in shell.exec_line("o", words, Shell.bash, "nt")


@pytest.mark.parametrize("kind", [Shell.bash, Shell.fish])
def test_a_unix_shell_beside_a_windows_prehole(kind):
    assert "prehole.exe env gh --shell " + kind in shell.set_all("gh", kind, kind, "nt")
    assert shell.exec_line("gh", ["gh"], kind, "nt").startswith("prehole.exe exec gh ")
    assert shell.exec_line("gh", ["gh"], kind, "posix").startswith("prehole exec gh ")
    assert shell.set_all("gh", Shell.powershell, Shell.powershell, "nt").startswith("prehole env ")


@pytest.mark.parametrize(("path", "kind"), TYPED)
def test_a_windows_certificate_path_reaches_curl(ask, path, kind):
    cert = r"C:\Users\Ada Lovelace\.prehole\certs\prehole.pem"
    line = shell.curl_line("none", "", kind, cacert=cert, system="nt")
    report = "REPORT " + line.partition(" ")[2]
    words = ask(path, kind, report, PREHOLE_URL="https://127.0.0.1:1")[0]
    assert words[:2] == ["--cacert", cert]  # there is no wslpath here, so it is as written
    assert ("--ssl-revoke-best-effort" in words) == (kind is Shell.powershell)


@pytest.mark.parametrize(("path", "kind"), TYPED)
@pytest.mark.parametrize("mode", ["basic", "header"])
async def test_curl_trusts_preholes_own_certificate(offered, backend, home, path, kind, mode):
    if not shutil.which("curl"):
        pytest.skip("no curl")
    if kind is Shell.powershell and os.name == "nt":
        pytest.skip("Windows' own curl has not been tried with it")
    make, typed = offered
    slug, server = await make("custom", mode=mode, header="X-Key")
    await server.stop()
    server.profile.listen.https = True
    Store(home).update(slug, lambda p: setattr(p.listen, "https", True) or p)
    await server.start()
    cacert = str(home.certs / "prehole.pem")
    lines = (
        shell.set_all(slug, kind, Shell.dotenv),
        shell.curl_line(mode, "X-Key", kind, cacert=cacert),
    )
    if kind is Shell.powershell:
        lines = (lines[0], lines[1].replace("curl.exe", "curl"))
    await typed(path, kind, *lines)
    assert backend.seen[-1]["target"] == "/"
    if kind is Shell.powershell and not shutil.which("powershell"):
        return  # the exec line starts `powershell`, which is only Windows' name for it
    await server.stop()  # exec brings its own
    backend.seen.clear()
    line = shell.curl_exec(slug, mode, "X-Key", kind, cacert=cacert)
    await typed(path, kind, line.replace("curl.exe", "curl"))
    assert backend.seen[-1]["target"] == "/"


def test_docker_values_are_bare():
    env = {"A": 'it\'s "x" $HOME #1', "B": ""}
    assert shell.assignments(env, Shell.docker) == ['A=it\'s "x" $HOME #1', "B="]
    for bad in ("se\ncret", "se\rcret", "se\x00cret", "se\tcret", "se\u2028cret"):
        with pytest.raises(ValueError, match="TOKEN holds") as raised:
            shell.assignments({"TOKEN": bad}, Shell.docker)
        assert "cret" not in str(raised.value)

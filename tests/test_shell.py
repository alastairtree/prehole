from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from shells import BASH, FISH, POWERSHELLS

from prehole import shell
from prehole.shell import Shell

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
        "stdin = '' if sys.stdin.isatty() else sys.stdin.buffer.read().decode('utf-8', 'replace')\n"
        "env = {k: v for k, v in os.environ.items() if k.startswith('PH_')}\n"
        "print(json.dumps([sys.argv[1:], env, stdin]))\n"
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
    argv, _, stdin = ask(path, kind, command, PH_USER="me", PH_KEY="se cret")
    assert argv[:5] == ["-u", "me:se cret", "-H", "X: a 'b' $c", "http://h/a?b=1&c=$(id)"]
    sent = stdin.replace("\r\n", "\n").removesuffix("\n") if argv[-1] == "@-" else argv[-1]
    assert sent == body if body else len(argv) == 5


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


def test_names_no_shell_can_hold_are_left_out():
    assert shell.assignments({"A;id": "1", "GOOD": "2"}, Shell.bash) == ["export GOOD=2"]

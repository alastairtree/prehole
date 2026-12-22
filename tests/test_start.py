"""How `prehole` starts: something on screen at once, and nothing loaded that is not needed."""

from __future__ import annotations

import subprocess
import sys

import pytest

from prehole import DOCS_URL, tui
from prehole.cli.app import app
from prehole.tui import terminal

# stops at the first import of Textual, and says what had happened by then
_UNTIL_TEXTUAL = """
import builtins, io, sys

class Tty(io.StringIO):
    def isatty(self):
        return True

real_import = builtins.__import__

def spy(name, *args, **kwargs):
    if name.split(".")[0] == "textual":
        said = sys.stderr.getvalue()
        builtins.__import__ = real_import
        sys.__stdout__.buffer.write(f"{'typer' in sys.modules}|{said}".encode())
        sys.__stdout__.flush()
        raise SystemExit(0)
    return real_import(name, *args, **kwargs)

from prehole.cli import main

sys.argv = ["prehole"]
sys.stdin, sys.stdout, sys.stderr = Tty(), Tty(), Tty()
builtins.__import__ = spy
main()
"""


def test_the_first_line_comes_before_textual_and_without_typer():
    run = subprocess.run(
        [sys.executable, "-c", _UNTIL_TEXTUAL], capture_output=True, timeout=30, check=True
    )
    typer_loaded, said = run.stdout.decode("utf-8").split("|", 1)
    assert typer_loaded == "False"
    assert "prehole" in said and "digging…" in said


def test_the_terminal_ui_needs_no_typer():
    code = "import sys, prehole.tui.app; sys.exit('typer' in sys.modules)"
    subprocess.run([sys.executable, "-c", code], timeout=30, check=True)


def test_the_line_is_wiped_as_the_screen_is_taken(monkeypatch):
    done: list[str] = []
    monkeypatch.setattr("prehole.tui.app.PreholeApp.__init__", lambda self, store=None: None)
    monkeypatch.setattr("prehole.tui.app.PreholeApp.run", lambda self: done.append("run"))
    monkeypatch.setattr("gc.disable", lambda: None)
    monkeypatch.setattr(terminal, "prepare", lambda environ: done.append("colours"))
    tui.run(ready=lambda: done.append("wipe"))
    assert done == ["colours", "wipe", "run"]


def test_help_ends_with_the_docs(capsys):
    with pytest.raises(SystemExit):
        app(["--help"], prog_name="prehole")
    assert capsys.readouterr().out.strip().endswith(f"Docs: {DOCS_URL}")


@pytest.mark.parametrize(
    "environ",
    [
        {"TERM": "xterm-256color", "WT_SESSION": "x"},
        {"TERM": "xterm-256color", "WSL_DISTRO_NAME": "Ubuntu"},
        {"TERM": "xterm-256color", "TERM_PROGRAM": "vscode"},
        {"TERM": "xterm-256color", "VTE_VERSION": "7600"},
        {"TERM": "xterm-kitty", "SSH_TTY": "/dev/pts/1"},
    ],
)
def test_full_colour_where_it_is_known(environ):
    terminal.prepare(environ)
    assert environ["COLORTERM"] == "truecolor"


@pytest.mark.parametrize(
    "environ",
    [
        {"TERM": "xterm-256color"},
        {"TERM": "xterm-256color", "WSL_DISTRO_NAME": "Ubuntu", "SSH_CONNECTION": "a b c d"},
        {"TERM": "xterm-256color", "VTE_VERSION": "3400"},
        {"TERM": "xterm-256color", "WT_SESSION": "x", "NO_COLOR": "1"},
        {"TERM": "xterm-256color", "WT_SESSION": "x", "TERM_PROGRAM": "Apple_Terminal"},
        {"TERM": "screen", "WT_SESSION": "x"},
        {"TERM": "screen-256color", "TMUX": "x", "WT_SESSION": "x"},
        {"TERM": "tmux-256color", "TMUX": "x", "WSL_DISTRO_NAME": "Ubuntu"},
        {"TERM": "xterm-256color", "STY": "x", "WT_SESSION": "x"},
        {"TERM": "linux", "WT_SESSION": "x"},
        {"TERM": "xterm-256color", "WT_SESSION": "x", "TEXTUAL_COLOR_SYSTEM": "256"},
    ],
)
def test_colours_are_left_alone_otherwise(environ):
    before = dict(environ)
    terminal.prepare(environ)
    assert environ == before


@pytest.mark.parametrize(("choice", "system"), [("256", "256"), ("16", "standard")])
def test_prehole_colors_overrides_everything(choice, system):
    environ = {"PREHOLE_COLORS": choice, "WT_SESSION": "x", "TEXTUAL_COLOR_SYSTEM": "truecolor"}
    terminal.prepare(environ)
    assert environ["TEXTUAL_COLOR_SYSTEM"] == system and "COLORTERM" not in environ

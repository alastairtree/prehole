"""Which program takes what is copied, and how it is handed over."""

from __future__ import annotations

import base64
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from large import same

from prehole.clipboard import SystemClipboard, Tool, powershell, tools

UNIX = pytest.mark.skipif(sys.platform == "win32", reason="the fake programs are shell scripts")


def fake(folder: Path, name: str, script: str = 'cat > "$OUT/{name}"') -> Path:
    """A program on PATH that writes what it is given to a file."""
    path = folder / name
    path.write_text(f"#!/bin/sh\n{script.format(name=name)}\n")
    path.chmod(0o755)
    return path


@pytest.fixture
def programs(tmp_path) -> Path:
    for name in ("pbcopy", "wl-copy", "xclip", "xsel", "clip.exe", "powershell.exe"):
        fake(tmp_path, name)
    return tmp_path


def environ(folder: Path, **more: str) -> dict[str, str]:
    return {"PATH": f"{folder}{os.pathsep}/bin{os.pathsep}/usr/bin", "OUT": str(folder), **more}


def names(found: list[Tool]) -> list[str]:
    return [Path(t.argv[0]).name for t in found]


@UNIX
def test_each_system_has_its_own(programs):
    linux = environ(programs, WAYLAND_DISPLAY="w", DISPLAY=":0")
    assert names(tools(linux, "linux", "6.1")) == ["wl-copy", "xclip", "xsel"]
    assert names(tools(environ(programs, DISPLAY=":0"), "linux", "6.1")) == ["xclip", "xsel"]
    assert tools(environ(programs), "linux", "6.1") == []
    assert names(tools(linux, "darwin", "23")) == ["pbcopy"]


@UNIX
def test_wsl_goes_to_windows_before_its_own_display(programs):
    shown = environ(programs, WAYLAND_DISPLAY="w", DISPLAY=":0")
    first = tools(shown, "linux", "5.15.1-microsoft-standard-WSL2")[0]
    assert Path(first.argv[0]).name == "clip.exe" and first.clip
    named = {**shown, "WSL_DISTRO_NAME": "Ubuntu"}
    assert names(tools(named, "linux", "6.1"))[:2] == ["clip.exe", "powershell.exe"]
    wsl = SystemClipboard(named, "linux", "6.1")
    assert wsl.put("plain") and (programs / "clip.exe").read_bytes() == "plain".encode("utf-16-le")
    assert wsl.put("中é") and (programs / "powershell.exe").read_text("utf-8") == "中é"


@UNIX
@pytest.mark.parametrize("name", ["SSH_CONNECTION", "SSH_TTY"])
def test_over_ssh_only_the_terminal_reaches_the_right_one(programs, name):
    far = environ(programs, DISPLAY=":0", **{name: "1"})
    for system in ("linux", "darwin", "win32"):
        assert tools(far, system, "microsoft") == []


def test_windows_needs_no_program():
    here = SystemClipboard({}, "win32", "11")
    assert here.tools() == [] and here.reachable
    assert not SystemClipboard({"SSH_CONNECTION": "1"}, "win32", "11").reachable


def test_the_text_goes_in_on_stdin(tmp_path):
    out, args = tmp_path / "out", tmp_path / "args"
    program = (
        "import sys, pathlib;"
        "pathlib.Path(sys.argv[2]).write_text(repr(sys.argv[1:]), encoding='utf-8');"
        "pathlib.Path(sys.argv[1]).write_bytes(sys.stdin.buffer.read())"
    )
    tool = Tool((sys.executable, "-c", program, str(out), str(args)))
    assert SystemClipboard().put("a secret é\n" * 100_000, [tool])
    assert out.read_bytes() == ("a secret é\n" * 100_000).encode()
    assert "secret" not in args.read_text(encoding="utf-8")


def test_the_next_is_tried_when_one_fails_or_hangs(tmp_path):
    fails = Tool((sys.executable, "-c", "raise SystemExit(1)"))
    hangs = Tool((sys.executable, "-c", "import time; time.sleep(60)"))
    missing = Tool((str(tmp_path / "none"),))
    works = Tool((sys.executable, "-c", "pass"))
    assert not SystemClipboard().put("x", [fails, missing])
    assert SystemClipboard().put("x", [fails, missing, works])
    # more than a pipe holds, so that it is the writing that hangs
    began = time.monotonic()
    assert not SystemClipboard(timeout=0.5).put("x" * 1_000_000, [hangs] * 20)
    assert time.monotonic() - began < 5  # one limit for all of them


def test_leaving_does_not_wait_for_a_program_that_hangs(tmp_path):
    ready = tmp_path / "ready"
    program = "import pathlib, sys, time; pathlib.Path(sys.argv[1]).touch(); time.sleep(60)"
    hangs = Tool((sys.executable, "-c", program, str(ready)))
    clipboard = SystemClipboard(timeout=50)
    took: list[bool] = []
    thread = threading.Thread(target=lambda: took.append(clipboard.put("x", [hangs, hangs])))
    thread.start()
    while not ready.exists():
        thread.join(0.02)
    clipboard.close()
    thread.join(20)
    assert took == [False]


@UNIX
def test_pbcopy_is_told_the_text_is_utf_8(programs):
    fake(programs, "pbcopy", 'echo "$LC_CTYPE/$LC_ALL" > "$OUT/locale"; cat > "$OUT/{name}"')
    clipboard = SystemClipboard(environ(programs, LC_ALL="C"), "darwin", "23")
    assert clipboard.put("é")
    assert (programs / "locale").read_text().strip() == "UTF-8/"
    assert (programs / "pbcopy").read_bytes()  # overwritten by what it was given


@UNIX
def test_a_program_that_stays_behind_holding_the_pipes_is_not_waited_for(programs):
    fake(programs, "xclip", 'cat > "$OUT/{name}.got"; sleep 3 &')
    clipboard = SystemClipboard(environ(programs, DISPLAY=":0"), "linux", "6", timeout=2)
    assert clipboard.put("kept")
    assert (programs / "xclip.got").read_text() == "kept"


@pytest.mark.skipif(
    "CI" not in os.environ or sys.platform not in ("win32", "darwin"),
    reason="only where nobody's clipboard is overwritten, and the system always has one",
)
def test_the_real_clipboard_gives_back_what_it_was_given():
    # one test, as there is one clipboard for all that run at the same time
    here = SystemClipboard()
    plain = ("a", "Bush hid the facts", '{"a": 1}\n', "x" * 3_000_000)
    others = ("é", "中文字符测试", "é😀 “quoted”\nsecond line\n", "中文 ok\n" * 300_000)
    for text in plain + others:
        assert here.put(text)
        assert same(read_clipboard(), text)
    if sys.platform != "win32":
        return
    # what WSL uses, as near to it as there is
    system = Path(os.environ["SYSTEMROOT"]) / "System32"
    clip = Tool((str(system / "clip.exe"),), clip=True)
    shell = powershell(str(system / "WindowsPowerShell" / "v1.0" / "powershell.exe"))
    for tool, text in [(clip, t) for t in plain] + [(shell, t) for t in plain + others]:
        assert SystemClipboard(timeout=60).put(text, [tool])
        assert same(read_clipboard().replace("\r\n", "\n"), text), (tool.argv[0], text[:20])
    assert not clip.takes("é")


def read_clipboard() -> str:
    if sys.platform == "darwin":
        read, encoding = ["pbpaste"], "utf-8"
    else:
        # base64, as what PowerShell prints goes through the console's own encoding
        script = (
            "Add-Type -AssemblyName System.Windows.Forms;"
            "$t = [Windows.Forms.Clipboard]::GetText('UnicodeText');"
            "[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t))"
        )
        read, encoding = ["powershell", "-NoProfile", "-STA", "-Command", script], "ascii"
    env = {**os.environ, "LC_CTYPE": "UTF-8", "LC_ALL": ""}
    back = subprocess.run(read, capture_output=True, env=env, check=True, timeout=60).stdout
    return back.decode(encoding) if encoding == "utf-8" else base64.b64decode(back).decode()

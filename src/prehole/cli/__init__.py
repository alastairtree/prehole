"""The command line: every feature as a one-liner.

`prehole` alone goes straight to the terminal UI, without the commands, to be quick about it.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable


def interactive() -> bool:
    """Whether there is a person at both ends."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        # Windows gives a pipe a legacy code page, which has no ◉ and few of anyone's names
        if (getattr(stream, "encoding", None) or "").lower() not in ("utf-8", "utf8"):
            reconfigure = getattr(stream, "reconfigure", None)
            if reconfigure:
                reconfigure(encoding="utf-8", errors="replace")

    if not sys.argv[1:] and interactive():
        _ui()
        return

    from prehole.cli.app import app

    app(prog_name="prehole")


def _ui() -> None:
    wipe = _greet()
    try:
        from prehole.tui import run

        run(ready=wipe)
    except KeyboardInterrupt:
        wipe()
        sys.exit(130)
    except Exception as error:
        wipe()
        from prehole.cli.common import complain, expected  # only now: this imports typer

        if not isinstance(error, expected()):
            raise
        complain(error)
        sys.exit(1)


def _greet() -> Callable[[], None]:
    """Say something at once, as the imports take a moment. Returns what takes it back."""
    if not sys.stderr.isatty():
        return lambda: None
    plain = "◉ prehole   digging…"
    colour = "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"
    escapes = _ansi()
    if colour and escapes:
        from prehole.tui.terminal import truecolor

        full = os.environ.get("COLORTERM") in ("truecolor", "24bit") or truecolor(os.environ)
        amber, muted = ("2;255;180;84", "2;139;131;160") if full else ("5;215", "5;103")
        line = f"\x1b[38;{amber}m◉\x1b[0m prehole   \x1b[38;{muted}mdigging…\x1b[0m"
    else:
        line = plain
    sys.stderr.write(line)
    sys.stderr.flush()
    waiting = [True]

    def wipe() -> None:
        if waiting:
            waiting.clear()
            sys.stderr.write("\r\x1b[K" if escapes else f"\r{' ' * len(plain)}\r")
            sys.stderr.flush()

    return wipe


def _ansi() -> bool:
    """Whether escape codes are understood; a Windows console has to be asked to."""
    if sys.platform != "win32":
        return os.environ.get("TERM") != "dumb"
    try:
        import ctypes
        import msvcrt

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(sys.stderr.fileno()))
        mode = ctypes.c_ulong()
        if not kernel.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING; Textual puts the mode back as it found it
        return bool(mode.value & 4 or kernel.SetConsoleMode(handle, mode.value | 4))
    except (OSError, ValueError, AttributeError):
        return False

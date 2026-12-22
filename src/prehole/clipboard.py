"""The system's own clipboard, where there is one to reach.

A terminal can be asked to copy (OSC 52), but many cap, refuse or ignore that, so the program the
system has for it goes first. Not over ssh: there the clipboard that matters is at the other end,
which only the terminal reaches.
"""

from __future__ import annotations

import contextlib
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

TIMEOUT = 5.0


@dataclass(frozen=True)
class Tool:
    """A program that reads stdin into the clipboard."""

    argv: tuple[str, ...]
    windows: bool = False  # clip.exe reads UTF-16 with a mark, the others UTF-8
    env: Mapping[str, str] = field(default_factory=dict)

    def encode(self, text: str) -> bytes:
        if self.windows:
            return b"\xff\xfe" + text.encode("utf-16-le", "replace")
        return text.encode("utf-8", "replace")


def is_wsl(environ: Mapping[str, str], release: str) -> bool:
    return "microsoft" in release.lower() or "WSL_DISTRO_NAME" in environ


def tools(environ: Mapping[str, str], system: str, release: str) -> list[Tool]:
    """What to try, best first; none where only the terminal can reach the right clipboard."""
    if environ.get("SSH_CONNECTION") or environ.get("SSH_TTY"):
        return []
    path = environ.get("PATH", "")

    def found(name: str, *more: str, **how: bool | dict[str, str]) -> list[Tool]:
        where = shutil.which(name, path=path)
        return [Tool((where, *more), **how)] if where else []  # ty: ignore[invalid-argument-type]

    if system == "win32":
        clip = Path(environ.get("SYSTEMROOT") or environ.get("SystemRoot") or r"C:\Windows")
        clip = clip / "System32" / "clip.exe"
        return [Tool((str(clip),), windows=True)] if clip.is_file() else []
    if system == "darwin":
        return found("pbcopy", env={"LC_CTYPE": "UTF-8", "LC_ALL": ""})
    out: list[Tool] = []
    if is_wsl(environ, release):  # first: WSLg sets DISPLAY and WAYLAND_DISPLAY too
        out += found("clip.exe", windows=True)
        mounted = Path("/mnt/c/Windows/System32/clip.exe")
        if not out and mounted.is_file():
            out.append(Tool((str(mounted),), windows=True))
    if environ.get("WAYLAND_DISPLAY"):
        out += found("wl-copy")
    if environ.get("DISPLAY"):
        out += found("xclip", "-selection", "clipboard")
        out += found("xsel", "-bi")
    return out


class SystemClipboard:
    """The clipboard of the machine prehole runs on, as far as it can be reached from here."""

    def __init__(
        self,
        environ: Mapping[str, str] | None = None,
        system: str = sys.platform,
        release: str | None = None,
        timeout: float = TIMEOUT,
    ) -> None:
        self.environ = os.environ if environ is None else environ
        self.system = system
        self.release = platform.release() if release is None else release
        self.timeout = timeout  # for all of them together
        self._closed = False
        self._running: subprocess.Popen[bytes] | None = None

    def tools(self) -> list[Tool]:
        return tools(self.environ, self.system, self.release)

    def put(self, text: str, choices: list[Tool] | None = None) -> bool:
        """Hand the text to the first that takes it. Blocks. By stdin, never as an argument."""
        until = time.monotonic() + self.timeout
        for tool in self.tools() if choices is None else choices:
            left = until - time.monotonic()
            if self._closed or left <= 0:
                break
            if self._give(tool, text, left):
                return True
        return False

    def _give(self, tool: Tool, text: str, timeout: float) -> bool:
        try:
            process = subprocess.Popen(  # noqa: S603
                tool.argv,
                stdin=subprocess.PIPE,
                # xclip and wl-copy stay behind to serve the text, holding whatever they are given
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={**self.environ, **tool.env},
            )
        except OSError:
            return False
        self._running = process
        if self._closed:  # while it was starting
            process.kill()
        # on Windows the timeout does not cover the writing, but a dead program ends that too
        guard = threading.Timer(timeout, process.kill)
        guard.daemon = True
        guard.start()
        try:
            process.communicate(tool.encode(text), timeout=timeout)
        except (OSError, ValueError, subprocess.SubprocessError):
            process.kill()
            if process.stdin:
                with contextlib.suppress(OSError):
                    process.stdin.close()
            process.wait()
        finally:
            guard.cancel()
            self._running = None
        return process.returncode == 0

    def close(self) -> None:
        """Stop a program that has not taken its text yet, so that nothing waits for it."""
        self._closed = True
        if (process := self._running) is not None:
            process.kill()

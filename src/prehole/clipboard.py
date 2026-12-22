"""The system's own clipboard, where there is one to reach.

A terminal can be asked to copy (OSC 52), but many cap, refuse or ignore that, so the program the
system has for it goes first. Not over ssh: there the clipboard that matters is at the other end,
which only the terminal reaches.
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path

TIMEOUT = 10.0  # for PowerShell to start from WSL, the first time

# text comes in as UTF-8, whatever the console is set to; exact, and there after it ends
_POWERSHELL = (
    "$ErrorActionPreference = 'Stop';"
    "$in = [Console]::OpenStandardInput();"
    "$text = (New-Object IO.StreamReader($in, (New-Object Text.UTF8Encoding $false))).ReadToEnd();"
    "Add-Type -AssemblyName System.Windows.Forms;"
    "[Windows.Forms.Clipboard]::SetText($text, 'UnicodeText')"
)


@dataclass(frozen=True)
class Tool:
    """A program that reads stdin into the clipboard."""

    argv: tuple[str, ...]
    # clip.exe guesses at what it is given. It is right about ASCII in UTF-16; it garbles some of
    # the rest, and with a mark to tell it leaves that mark in the clipboard.
    clip: bool = False
    env: Mapping[str, str] = field(default_factory=dict)

    def takes(self, text: str) -> bool:
        return not self.clip or text.isascii()

    def encode(self, text: str) -> bytes:
        return text.encode("utf-16-le" if self.clip else "utf-8", "replace")


def powershell(program: str) -> Tool:
    return Tool((program, "-NoProfile", "-NonInteractive", "-STA", "-Command", _POWERSHELL))


def is_remote(environ: Mapping[str, str]) -> bool:
    return bool(environ.get("SSH_CONNECTION") or environ.get("SSH_TTY"))


def is_wsl(environ: Mapping[str, str], release: str) -> bool:
    return "microsoft" in release.lower() or "WSL_DISTRO_NAME" in environ


def tools(environ: Mapping[str, str], system: str, release: str) -> list[Tool]:
    """The programs to try, best first; none where only the terminal reaches the right clipboard."""
    if is_remote(environ) or system == "win32":
        return []
    path = environ.get("PATH", "")

    def found(name: str, *more: str, env: dict[str, str] | None = None) -> list[Tool]:
        where = shutil.which(name, path=path)
        return [Tool((where, *more), env=env or {})] if where else []

    def of_windows(name: str, folder: str) -> str | None:
        mounted = Path("/mnt/c/Windows/System32") / folder / name  # PATH may leave Windows out
        return shutil.which(name, path=path) or (str(mounted) if mounted.is_file() else None)

    if system == "darwin":
        return found("pbcopy", env={"LC_CTYPE": "UTF-8", "LC_ALL": ""})
    out: list[Tool] = []
    if is_wsl(environ, release):  # first: WSLg sets DISPLAY and WAYLAND_DISPLAY too
        if clip := of_windows("clip.exe", ""):
            out.append(Tool((clip,), clip=True))
        if shell := of_windows("powershell.exe", "WindowsPowerShell/v1.0"):
            out.append(powershell(shell))
    if environ.get("WAYLAND_DISPLAY"):
        out += found("wl-copy")
    if environ.get("DISPLAY"):
        out += found("xclip", "-selection", "clipboard")
        out += found("xsel", "-bi")
    return out


def _put_on_windows(text: str, until: float) -> bool:
    """Hand the text to Windows itself, which unlike clip.exe takes it exactly as it is."""
    if sys.platform != "win32":
        return False
    user = ctypes.WinDLL("user32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    pointer, number = ctypes.c_void_p, ctypes.c_int
    user.CreateWindowExW.argtypes = [
        *(wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD),
        *(number, number, number, number, pointer, pointer, pointer, pointer),
    ]
    user.CreateWindowExW.restype = pointer
    user.DestroyWindow.argtypes = user.OpenClipboard.argtypes = [pointer]
    user.SetClipboardData.argtypes = [wintypes.UINT, pointer]
    user.SetClipboardData.restype = pointer
    kernel.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel.GlobalAlloc.restype = kernel.GlobalLock.restype = pointer
    kernel.GlobalLock.argtypes = kernel.GlobalUnlock.argtypes = [pointer]
    kernel.GlobalFree.argtypes = [pointer]

    data = text.encode("utf-16-le", "replace") + b"\0\0"
    unicode_text, moveable = 13, 2
    # what is put there must have an owner, and a window is what can be one
    window = user.CreateWindowExW(0, "STATIC", None, 0, 0, 0, 0, 0, None, None, None, None)
    try:
        while not user.OpenClipboard(window):  # another program has it open, for a moment
            if time.monotonic() > until:
                return False
            time.sleep(0.01)
        try:
            memory = kernel.GlobalAlloc(moveable, len(data))
            if not memory:
                return False
            ctypes.memmove(kernel.GlobalLock(memory), data, len(data))
            kernel.GlobalUnlock(memory)
            if user.EmptyClipboard() and user.SetClipboardData(unicode_text, memory):
                return True  # and the memory is the system's now
            kernel.GlobalFree(memory)
            return False
        finally:
            user.CloseClipboard()
    finally:
        if window:
            user.DestroyWindow(window)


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

    @property
    def native(self) -> bool:
        """Windows, where no program is needed."""
        return self.system == "win32" and not is_remote(self.environ)

    @property
    def reachable(self) -> bool:
        return self.native or bool(self.tools())

    def put(self, text: str, choices: list[Tool] | None = None) -> bool:
        """Hand the text to the first that takes it. Blocks. By stdin, never as an argument."""
        until = time.monotonic() + self.timeout
        if choices is None and self.native:
            return _put_on_windows(text, until)
        for tool in self.tools() if choices is None else choices:
            left = until - time.monotonic()
            if self._closed or left <= 0:
                break
            if tool.takes(text) and self._give(tool, text, left):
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

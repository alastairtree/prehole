"""The one reader of what is typed: for a tunnel's questions and a pasted sign-in address.

Two readers would share the lines out between them, and a read that nobody is waiting for any more
would take what was typed next, a password perhaps, and show it. So there is one thread, which
reads only while somebody is listening and can always be stopped.
"""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import os
import select
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

_TICK = 0.05  # seconds between looks at whether anyone is still listening
Deliver = Callable[[str | None], None]


@dataclass(eq=False)
class _Listener:
    deliver: Deliver
    hidden: bool
    once: bool


class Reader:
    """Gives each line to whoever started listening last."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._listeners: list[_Listener] = []
        self._thread: threading.Thread | None = None
        self._pending = b""
        self._saved: Any = None  # the terminal's settings, to put back

    def listen(self, deliver: Deliver, *, hidden: bool = False, once: bool = True) -> Callable:
        """Call `deliver` with lines, or None at the end of input. Returns how to stop."""
        listener = _Listener(deliver, hidden, once)
        with self._lock:
            if once:
                self._forget_typed()  # typed before the question is not an answer to it
            self._listeners.append(listener)
            self._set_echo()
            if self._thread is None:
                # a daemon: a question nobody answers must not stop prehole from ending
                self._thread = threading.Thread(target=self._run, daemon=True)
                self._thread.start()

        def stop() -> None:
            with self._lock:
                if listener in self._listeners:
                    self._listeners.remove(listener)
                    if once:
                        self._forget_typed()  # a half typed password goes no further
                    self._set_echo()

        return stop

    def _run(self) -> None:
        while True:
            with self._lock:
                if not self._listeners:
                    self._thread = None
                    return
            try:
                ready = self._wait()
            except (OSError, ValueError):
                ready = True  # no way to wait on it: the read says what is wrong
            if not ready:
                continue
            with self._lock:
                if not self._listeners:
                    continue  # stopped while waiting: what is typed is not ours
                self._take()

    def _wait(self) -> bool:
        if os.name == "nt":
            import msvcrt

            if not sys.stdin.isatty():
                return True
            if msvcrt.kbhit():
                return True
            threading.Event().wait(_TICK)
            return False
        return bool(select.select([sys.stdin.fileno()], [], [], _TICK)[0])

    def _take(self) -> None:
        if os.name == "nt" and sys.stdin.isatty():
            import msvcrt

            self._keys(msvcrt)
            return
        try:
            chunk = os.read(sys.stdin.fileno(), 4096)
        except (OSError, ValueError):
            chunk = b""
        if not chunk:
            last, self._pending = self._pending, b""
            if last:
                self._give(last)
            while self._listeners:
                self._listeners.pop().deliver(None)
            self._set_echo()
            return
        *lines, self._pending = (self._pending + chunk).split(b"\n")
        for line in lines:
            self._give(line)

    def _keys(self, console: Any) -> None:
        """Windows gives one key at a time, and leaves the editing and the echo to us."""
        while self._listeners and console.kbhit():
            key = console.getwch()
            hidden = self._listeners[-1].hidden
            if key in ("\x00", "\xe0"):  # an arrow or function key: two parts, both ignored
                console.getwch()
            elif key in ("\r", "\n"):
                console.putwch("\r")
                console.putwch("\n")
                line, self._pending = self._pending, b""
                self._give(line)
            elif key in ("\x03", "\x1a"):  # Ctrl-C, Ctrl-Z
                self._pending = b""
                self._listeners.pop().deliver(None)
            elif key == "\b":
                if self._pending:
                    text = self._pending.decode("utf-8", "replace")[:-1]
                    self._pending = text.encode("utf-8")
                    if not hidden:
                        for part in "\b \b":
                            console.putwch(part)
            else:
                self._pending += key.encode("utf-8", "replace")
                if not hidden:
                    console.putwch(key)

    def _give(self, line: bytes) -> None:
        if not self._listeners:
            return  # nobody asked for it
        listener = self._listeners[-1]
        if listener.once:
            self._listeners.pop()
        if listener.hidden and os.name != "nt":
            print(file=sys.stderr, flush=True)  # the Enter was not echoed
        self._set_echo()
        listener.deliver(line.decode("utf-8", "replace").rstrip("\r"))

    def _forget_typed(self) -> None:
        self._pending = b""
        with contextlib.suppress(Exception):
            if os.name == "nt":
                import msvcrt

                while msvcrt.kbhit():
                    msvcrt.getwch()
            else:
                import termios

                termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)

    def _set_echo(self) -> None:
        """Echo off while the one being listened for is secret, as it was otherwise."""
        hidden = bool(self._listeners) and self._listeners[-1].hidden
        with contextlib.suppress(Exception):  # Windows, or no terminal
            import termios

            fd = sys.stdin.fileno()
            if hidden and self._saved is None:
                self._saved = termios.tcgetattr(fd)
                quiet = termios.tcgetattr(fd)
                quiet[3] &= ~termios.ECHO
                termios.tcsetattr(fd, termios.TCSADRAIN, quiet)
            elif not hidden and self._saved is not None:
                saved, self._saved = self._saved, None
                termios.tcsetattr(fd, termios.TCSADRAIN, saved)

    def restore(self) -> None:
        with self._lock:
            self._listeners.clear()
            self._set_echo()


reader = Reader()
atexit.register(reader.restore)


async def read_line(prompt: str, *, hidden: bool = False) -> str | None:
    """Ask on stderr and wait for a line; None at the end of input. Cancelling stops reading."""
    loop = asyncio.get_running_loop()
    result: asyncio.Future[str | None] = loop.create_future()

    def settle(line: str | None) -> None:
        if not result.done():
            result.set_result(line)

    def deliver(line: str | None) -> None:
        with contextlib.suppress(RuntimeError):  # the loop has gone
            loop.call_soon_threadsafe(settle, line)

    stop = reader.listen(deliver, hidden=hidden)
    print(prompt, end="", file=sys.stderr, flush=True)
    try:
        return await result
    except asyncio.CancelledError:
        print(file=sys.stderr, flush=True)
        raise
    finally:
        stop()


def lines() -> tuple[asyncio.Queue[str], Callable[[], None]]:
    """Every line typed from now on, until the returned function is called."""
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[str] = asyncio.Queue()

    def deliver(line: str | None) -> None:
        if line is not None:
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(queue.put_nowait, line)

    return queue, reader.listen(deliver, once=False)

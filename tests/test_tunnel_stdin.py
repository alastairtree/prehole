"""The one reader of typed lines, on a real pseudo terminal."""

from __future__ import annotations

import asyncio
import io
import os

import pytest

from prehole.cli import stdin

posix = pytest.mark.skipif(os.name != "posix", reason="a pseudo terminal")


@pytest.fixture
def terminal(monkeypatch):
    """A terminal whose far end the test types on."""
    import pty

    far, near = pty.openpty()
    stream = io.TextIOWrapper(io.FileIO(near, "r", closefd=False))
    monkeypatch.setattr("sys.stdin", stream)
    yield far, near
    stdin.reader.restore()
    os.close(far)
    os.close(near)


def echoes(fd: int) -> bool:
    import termios

    return bool(termios.tcgetattr(fd)[3] & termios.ECHO)


async def listening() -> None:
    """Let a read that was just started get as far as listening."""
    for _ in range(3):
        await asyncio.sleep(0)


@posix
async def test_a_withdrawn_question_takes_nothing_typed_after_it(terminal):
    far, near = terminal
    first = asyncio.create_task(stdin.read_line("password: ", hidden=True))
    await listening()
    assert not echoes(near)
    os.write(far, b"rig")  # half typed when the server gives up
    first.cancel()
    await asyncio.gather(first, return_exceptions=True)
    assert echoes(near)
    second = asyncio.create_task(stdin.read_line("name: "))
    await listening()
    os.write(far, b"me\n")
    async with asyncio.timeout(5):
        assert await second == "me"


@posix
async def test_the_latest_listener_gets_the_line(terminal):
    far, _ = terminal
    queue, stop = stdin.lines()
    question = asyncio.create_task(stdin.read_line("? "))
    await listening()
    os.write(far, b"yes\n")
    async with asyncio.timeout(5):
        assert await question == "yes"
        os.write(far, b"http://pasted\n")
        assert await queue.get() == "http://pasted"
    stop()


def test_windows_keys(monkeypatch):
    typed = list("ab\bc\x00K\r")
    shown: list[str] = []

    class Console:
        def kbhit(self):
            return bool(typed)

        def getwch(self):
            return typed.pop(0)

        def putwch(self, key):
            shown.append(key)

    reader = stdin.Reader()
    got: list[str | None] = []
    reader._listeners.append(stdin._Listener(got.append, hidden=True, once=True))
    reader._keys(Console())
    assert got == ["ac"] and shown == ["\r", "\n"]  # nothing of a secret is shown

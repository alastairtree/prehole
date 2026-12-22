"""Replacing things in a stream, holding back only what more bytes could change."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Protocol


class StreamFilter(Protocol):
    """Changes a body chunk by chunk."""

    def feed(self, chunk: bytes) -> bytes: ...

    def flush(self) -> bytes: ...


Matches = Callable[[bytes], Iterator[tuple[int, int, bytes]]]
Undecided = Callable[[bytes, int], int]


class Replacer:
    """Replaces matches, holding back only a tail whose fate depends on bytes not yet seen."""

    def __init__(self, matches: Matches, undecided: Undecided):
        self._matches = matches
        self._undecided = undecided  # first position >= n that cannot be judged yet
        self._tail = b""

    def feed(self, chunk: bytes) -> bytes:
        data = self._tail + chunk
        out, used = self._replace(data, self._undecided(data, 0))
        self._tail = data[used:]
        return out

    def flush(self) -> bytes:
        data, self._tail = self._tail, b""
        return self._replace(data, len(data))[0]

    def _replace(self, data: bytes, hold: int) -> tuple[bytes, int]:
        out: list[bytes] = []
        position = 0
        for start, end, replacement in self._matches(data):
            if start >= hold:
                break
            out += (data[position:start], replacement)
            position = end
            if end > hold:
                hold = self._undecided(data, end)
        out.append(data[position:hold])
        return b"".join(out), hold


def apply(stream: StreamFilter, value: str) -> str:
    data = value.encode("utf-8", "surrogateescape")
    return (stream.feed(data) + stream.flush()).decode("utf-8", "surrogateescape")

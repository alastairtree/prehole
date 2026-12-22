"""Blanking out credentials that a backend echoes, however it has escaped them."""

from __future__ import annotations

import functools
import json
import re
from collections.abc import Iterable, Iterator
from typing import NamedTuple

from .replacer import Replacer, StreamFilter, apply

MASK = "[masked by prehole]"
MIN_SECRET = 8
_WIDEST = 10  # no character of a credential is written in more bytes than this, nearly always
_PROBE = 4  # characters looked at before a candidate is examined one by one

Spelling = tuple[tuple[bytes, ...], ...]  # for each character, the ways it may be written

_ENTITIES = {"&": b"&amp;", '"': b"&quot;", "<": b"&lt;", ">": b"&gt;", "'": b"&apos;"}
_ESCAPE_MARKS = (b"\\", b"%", b"&")  # every escaped spelling of a character starts with one


def _spellings_of(char: str) -> tuple[bytes, ...]:
    """A character as it is, then every escaped spelling of it, in lower case."""
    raw = char.encode("utf-8", "surrogateescape")
    code = ord(char)
    escaped = {
        json.dumps(char)[1:-1].encode(),
        b"".join(b"%%%02x" % byte for byte in raw),
        b"&#%d;" % code,
        b"&#%03d;" % code,
        b"&#x%x;" % code,
    }
    if code <= 0xFFFF:
        escaped.add(b"\\u%04x" % code)
    if char in '/"\\':
        escaped.add(b"\\" + raw)
    if char == " ":
        escaped.add(b"+")
    if char in _ENTITIES:
        escaped.add(_ENTITIES[char])
    escaped.discard(raw)
    return (raw, *sorted(escaped, key=len, reverse=True))


def _head(spelling: bytes, *, exact: bool) -> tuple[bytes, bytes]:
    """The first byte of a spelling, and a pattern for the rest of it."""
    rest = re.escape(spelling[1:])
    return spelling[:1], rest if exact or not rest else b"(?i:" + rest + b")"


def _secret_pattern(chars: Spelling) -> tuple[set[bytes], bytes]:
    """The bytes a credential may start with, and a pattern to follow one of them."""
    heads: set[bytes] = set()
    first = []
    for index, spelling in enumerate(chars[0]):
        head, rest = _head(spelling, exact=index == 0)
        heads.add(head)
        first.append(b"(?<=" + re.escape(head) + b")" + rest)
    others = []
    for spellings in chars[1:]:
        options = [re.escape(spellings[0])]
        options += [b"(?i:" + re.escape(s) + b")" for s in spellings[1:]]
        others.append(b"(?:" + b"|".join(options) + b")")
    return heads, b"(?:" + b"|".join(first) + b")" + b"".join(others)


def _any_byte(heads: set[bytes]) -> bytes:
    return b"[" + b"".join(re.escape(head) for head in sorted(heads)) + b"]"


# compiling is slow for a long token, and every response needs the same patterns
@functools.lru_cache(maxsize=64)
def _compile(credentials: tuple[str, ...]) -> _Patterns:
    raws = [c.encode("utf-8", "surrogateescape") for c in credentials]
    spellings = [tuple(_spellings_of(char) for char in c) for c in credentials]
    if not credentials:
        never = re.compile(rb"(?!)")
        return _Patterns(never, never, never, never, spellings)
    heads: set[bytes] = set()
    bodies, starts = [], []
    for chars in spellings:
        first, body = _secret_pattern(chars)
        heads |= first
        bodies.append(body)
        starts.append(_secret_pattern(chars[:_PROBE])[1])
    # a leading set of bytes lets the regex engine skip quickly to candidates
    lead = _any_byte(heads)
    return _Patterns(
        plain=re.compile(b"|".join(map(re.escape, raws))),
        escaped=re.compile(lead + b"(?:" + b"|".join(bodies) + b")"),
        heads=re.compile(lead),
        starts=re.compile(lead + b"(?:" + b"|".join(starts) + b")"),
        spellings=spellings,
    )


class _Patterns(NamedTuple):
    plain: re.Pattern[bytes]  # the credentials as they are
    escaped: re.Pattern[bytes]  # however they are written
    heads: re.Pattern[bytes]  # a byte one may start with
    starts: re.Pattern[bytes]  # the first few characters of one
    spellings: list[Spelling]


def _starts(data: bytes, position: int, chars: Spelling) -> bool:
    """Whether data from position on is the unfinished start of a credential."""
    at = {position}
    for spellings in chars:
        following = set()
        for here in at:
            for index, spelling in enumerate(spellings):
                seen = data[here : here + len(spelling)]
                if index:
                    seen = seen.lower()
                if seen == spelling:
                    following.add(here + len(spelling))
                elif here + len(seen) == len(data) and spelling.startswith(seen):
                    return True
        if not following:
            return False
        at = following
    return False  # all of it is here: the pattern's business


class Masker:
    """Blanks out credentials that a response echoes, however they are escaped."""

    def __init__(self, credentials: Iterable[str]):
        wanted = {c for c in credentials if len(c) >= MIN_SECRET}
        self._credentials = tuple(sorted(wanted, key=lambda c: (-len(c), c)))
        self._patterns = _compile(self._credentials)
        self._spellings = self._patterns.spellings
        self._raws = [c.encode("utf-8", "surrogateescape") for c in self._credentials]
        longest = max(map(len, self._spellings), default=0)
        self._window = _WIDEST * longest

    def __bool__(self) -> bool:
        return bool(self._credentials)

    def __repr__(self) -> str:
        return f"Masker({len(self._credentials)} credentials)"

    def _matches(self, data: bytes) -> Iterator[tuple[int, int, bytes]]:
        escapes = any(mark in data for mark in _ESCAPE_MARKS) or (
            b"+" in data and any(b" " in raw for raw in self._raws)
        )
        # searching for bytes is far quicker than the regex engine, and finding none is usual
        if not escapes and not any(raw in data for raw in self._raws):
            return
        pattern = self._patterns.escaped if escapes else self._patterns.plain
        for match in pattern.finditer(data):
            yield match.start(), match.end(), MASK.encode()

    def _undecided(self, data: bytes, start: int) -> int:
        if not self._spellings:
            return len(data)
        begin = max(start, len(data) - self._window)
        if any(data.find(mark, begin) >= 0 for mark in (*_ESCAPE_MARKS, b"+")):
            # far from the end, ask the regex engine which candidates deserve a closer look
            near = max(begin, len(data) - _PROBE * _WIDEST)
            position = begin
            while position < len(data):
                pattern = self._patterns.starts if position < near else self._patterns.heads
                found = pattern.search(data, position)
                if found is None:
                    if position >= near:
                        break
                    position = near
                    continue
                position = found.start()
                if any(_starts(data, position, chars) for chars in self._spellings):
                    return position
                position += 1
            return len(data)
        # no escapes near the end: only the plain spellings can be arriving
        earliest = len(data)
        for raw in self._raws:
            position = data.find(raw[:1], max(start, len(data) - len(raw) + 1))
            while 0 <= position < earliest:
                if raw.startswith(data[position:]):
                    earliest = position
                    break
                position = data.find(raw[:1], position + 1)
        return earliest

    def stream(self) -> StreamFilter:
        return Replacer(self._matches, self._undecided)

    def text(self, value: str) -> str:
        return apply(self.stream(), value)

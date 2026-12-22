"""Reading the logs back: by day, from the end, and as they grow."""

from __future__ import annotations

import asyncio
import os
import re
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import date
from pathlib import Path
from typing import Any, NamedTuple, TypeVar

from prehole.logs import har
from prehole.logs.access import AccessEntry, parse_line
from prehole.paths import Home

_T = TypeVar("_T")
_NAME = re.compile(r"(\d{4}-\d{2}-\d{2})\.(log|har)")
_BLOCK = 65536
_ANCHOR = 4096  # how much of what was read identifies our place after a trim
_CHUNK = 1024 * 1024


def log_files(home: Home, slug: str) -> Iterator[tuple[date, Path]]:
    """Every log file of a profile with its day, in no particular order."""
    try:
        paths = list(home.log_dir(slug).iterdir())
    except (FileNotFoundError, NotADirectoryError):
        return
    for path in paths:
        match = _NAME.fullmatch(path.name)
        if match:
            try:
                yield date.fromisoformat(match[1]), path
            except ValueError:
                continue


class Summary(NamedTuple):
    """What a profile's logs take up."""

    files: int
    bytes: int
    oldest: date | None


def summary(home: Home, slug: str) -> Summary:
    """How many log files there are, their size and the first day."""
    files, size, oldest = 0, 0, None
    for day, path in log_files(home, slug):
        try:
            size += path.lstat().st_size
        except FileNotFoundError:
            continue
        files += 1
        oldest = day if oldest is None else min(day, oldest)
    return Summary(files, size, oldest)


def days(home: Home, slug: str) -> list[date]:
    """The days there are logs for, newest first."""
    return sorted({day for day, _ in log_files(home, slug)}, reverse=True)


def _reversed_lines(path: Path) -> Iterator[bytes]:
    """Lines from the last to the first, reading only as far back as they are asked for."""
    try:
        file = path.open("rb")
    except FileNotFoundError:
        return
    with file:
        position = file.seek(0, os.SEEK_END)
        parts: list[bytes] = []  # the pieces of an unfinished line, last first
        while position:
            step = min(_BLOCK, position)
            position -= step
            file.seek(position)
            first, *lines = file.read(step).split(b"\n")
            if not lines:
                parts.append(first)
                continue
            lines[-1] += b"".join(reversed(parts))
            parts = [first]
            yield from reversed(lines)
        yield b"".join(reversed(parts))


def _latest(
    home: Home,
    slug: str,
    suffix: str,
    parse: Callable[[bytes], _T | None],
    day: date | None,
    limit: int | None,
) -> list[_T]:
    found: list[_T] = []
    for each in [day] if day else days(home, slug):
        for line in _reversed_lines(home.log_dir(slug) / f"{each.isoformat()}.{suffix}"):
            if limit is not None and len(found) >= limit:
                break
            value = parse(line)
            if value is not None:
                found.append(value)
    found.reverse()
    return found


def _parse_access(line: bytes) -> AccessEntry | None:
    return parse_line(line.decode("utf-8", "replace"))


def access_entries(
    home: Home, slug: str, day: date | None = None, limit: int | None = None
) -> list[AccessEntry]:
    """The last `limit` entries of a day (or of all days), oldest first."""
    return _latest(home, slug, "log", _parse_access, day, limit)


def har_entries(
    home: Home, slug: str, day: date | None = None, limit: int | None = None
) -> list[dict[str, Any]]:
    """The last `limit` HAR entries of a day (or of all days), oldest first."""
    return _latest(home, slug, "har", har.parse, day, limit)


def _matches(entry: dict[str, Any], access: AccessEntry) -> bool:
    try:
        started = entry["startedDateTime"]
        method = "WS" if entry.get("_resourceType") == "websocket" else entry["request"]["method"]
        duration = access.duration_ms
        return (
            started[:19] == access.time.isoformat()[:19]
            and method == access.method
            and entry["_target"] == access.target
            and (entry["response"]["status"] or None) == access.status
            and entry["response"]["bodySize"] == access.size
            and entry["_client"] == access.client
            and entry["_user"] == access.user
            # the HAR keeps microseconds rounded; allow for rounding twice
            and (duration is None or abs(entry["time"] - duration) < 0.002)
        )
    except (KeyError, TypeError):
        return False


def find_har_entry(home: Home, slug: str, access: AccessEntry) -> dict[str, Any] | None:
    """The captured exchange an access log line is about, if it was captured."""
    target = har.dumps({"_target": access.target})[1:-1]
    # filed under the day it finished, which may be after the day it started
    start = access.time.astimezone().date()
    for day in sorted(d for d in days(home, slug) if d >= start):
        for line in _reversed_lines(home.log_dir(slug) / f"{day.isoformat()}.har"):
            if target not in line:
                continue
            value = har.parse(line)
            if value is not None and _matches(value, access):
                return value
    return None


class _Tail:
    """A position in a growing log file that may be replaced by its newer half.

    The file is not kept open (Windows could not then replace it): the bytes just before the
    position say whether it is still the same place.
    """

    def __init__(self, path: Path, *, at_end: bool) -> None:
        self.path = path
        self.position = 0
        self.anchor = b""
        if at_end:
            try:
                with path.open("rb") as file:
                    size = file.seek(0, os.SEEK_END)
                    file.seek(max(size - _CHUNK, 0))
                    data = file.read(size - file.tell())
            except FileNotFoundError:
                return
            complete = data[: data.rfind(b"\n") + 1]
            self.position = size - (len(data) - len(complete))
            self.anchor = complete[-_ANCHOR:]

    def _find_again(self, data: bytes) -> int:
        """Where to carry on in a file that was trimmed."""
        found = data.rfind(self.anchor)
        if found >= 0:
            return found + len(self.anchor)
        # only the end of what we had read survived, at the start of the file
        for start, byte in enumerate(self.anchor[:-1]):
            if byte == 0x0A and data.startswith(self.anchor[start + 1 :]):
                return len(self.anchor) - start - 1
        return 0

    def read(self) -> list[bytes]:
        """The complete lines added since the last read."""
        try:
            with self.path.open("rb") as file:
                file.seek(self.position - len(self.anchor))
                if file.read(len(self.anchor)) != self.anchor:
                    file.seek(0)
                    self.position = self._find_again(file.read())
                    self.anchor = b""
                file.seek(self.position)
                data = file.read(_CHUNK)
                while data and b"\n" not in data:
                    more = file.read(_CHUNK)
                    if not more:
                        break
                    data += more
        except FileNotFoundError:
            return []
        complete = data[: data.rfind(b"\n") + 1]
        self.position += len(complete)
        self.anchor = (self.anchor + complete)[-_ANCHOR:]
        return complete.split(b"\n")[:-1]


def _newest_log(home: Home, slug: str, after: date | None) -> tuple[date, Path] | None:
    """The oldest access log newer than `after`, or the newest of all when `after` is None."""
    logs = sorted((d, p) for d, p in log_files(home, slug) if p.suffix == ".log")
    if after is None:
        return logs[-1] if logs else None
    return next(((d, p) for d, p in logs if d > after), None)


def follow(home: Home, slug: str, *, poll: float = 0.2) -> AsyncIterator[AccessEntry]:
    """Entries logged from now on, like `tail -f`, until the caller stops asking."""
    # the starting place is taken here, not at the first `anext`
    current = _newest_log(home, slug, None)
    day = current[0] if current else None
    tail = _Tail(current[1], at_end=True) if current else None

    async def entries() -> AsyncIterator[AccessEntry]:
        nonlocal day, tail
        while True:
            # look for a newer day before reading, so the old file is drained before leaving it
            newer = _newest_log(home, slug, day) if day else _newest_log(home, slug, date.min)
            lines = tail.read() if tail else []
            for line in lines:
                entry = _parse_access(line)
                if entry is not None:
                    yield entry
            if lines:
                continue
            if newer:
                day, tail = newer[0], _Tail(newer[1], at_end=False)
                continue
            await asyncio.sleep(poll)

    return entries()

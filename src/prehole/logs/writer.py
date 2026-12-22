"""Writing a profile's traffic to disk, off the event loop."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import dataclasses
import os
import queue
import re
import shutil
import threading
import time
from collections.abc import Callable
from datetime import date, datetime
from pathlib import Path
from typing import IO, Any, NamedTuple

from filelock import BaseFileLock, FileLock

from prehole.engine.events import Exchange
from prehole.logs import har
from prehole.logs.access import format_line
from prehole.logs.reader import log_files
from prehole.paths import Home
from prehole.profile import Logging

_Job = Callable[[], None]
_IDLE_CHECK = 60.0  # how often a quiet writer looks for a new day
_LOCK_TIMEOUT = 30.0
_LOCK_NAME = re.compile(r"\.(\d{4}-\d{2}-\d{2})\.(?:log|har)\.lock")
_STALE = 60  # seconds
_BUSY_TRIES = 6  # Windows will not delete a file someone has open for a moment


class Cleared(NamedTuple):
    """What clearing did: how many files went, and the names of those that stayed."""

    removed: int
    left: list[str]


def clear_logs(home: Home, slug: str) -> Cleared:
    """Delete a profile's log files, keeping out other processes that are writing them."""
    removed, left = 0, []
    for _, path in list(log_files(home, slug)):
        try:
            with _file_lock(path):
                _delete(path)
        except FileNotFoundError:
            continue
        except OSError:  # a lock that is never released is one too
            left.append(path.name)
        else:
            removed += 1
    _sweep(home.log_dir(slug))
    return Cleared(removed, sorted(left))


def _sweep(folder: Path) -> None:
    """Remove what a killed prehole left half written; a file still being written is newer."""
    with contextlib.suppress(OSError):
        for path in folder.glob(".*.tmp"):
            if time.time() - path.stat().st_mtime > _STALE:
                path.unlink(missing_ok=True)


def _delete(path: Path) -> None:
    """Remove the file, or the link itself when it is one."""
    for attempt in range(1, _BUSY_TRIES):
        try:
            path.unlink()
            return
        except PermissionError:
            time.sleep(0.05 * attempt)
    path.unlink()


def _file_lock(path: Path) -> BaseFileLock:
    """Other processes may be writing the same file."""
    return FileLock(path.with_name(f".{path.name}.lock"), timeout=_LOCK_TIMEOUT, mode=0o600)


class TrafficLog:
    """One profile's access log and HAR capture, written in order by a background thread."""

    def __init__(
        self,
        home: Home,
        slug: str,
        settings: Logging,
        on_problem: Callable[[str], None] | None = None,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.settings = settings
        self._folder = home.log_dir(slug)
        self._home = home
        self._slug = slug
        self._on_problem = on_problem
        self._clock = clock
        self._loop: asyncio.AbstractEventLoop | None = None
        self._queue: queue.SimpleQueue[_Job | None] = queue.SimpleQueue()
        self._failing: set[str] = set()
        self._day: date | None = None
        self._closed = False
        self._thread = threading.Thread(target=self._run, name=f"log-{slug}", daemon=True)
        self._thread.start()

    def record(self, exchange: Exchange) -> None:
        """Queue a finished exchange. Never waits for the disk and never raises."""
        try:
            self._enqueue(exchange)
        except Exception as error:
            with contextlib.suppress(Exception):
                self._report(f"cannot log to {self._folder}: {type(error).__name__}")

    def _enqueue(self, exchange: Exchange) -> None:
        settings = self.settings
        if self._closed or not (settings.access or settings.bodies):
            return
        with contextlib.suppress(RuntimeError):
            self._loop = asyncio.get_running_loop()
        snapshot = _snapshot(exchange)
        day, keep = self._today(), settings.keep_days
        limit = int(min(settings.max_mb * 1024 * 1024, 2**62))  # inf: no limit
        access, bodies = settings.access, settings.bodies

        def job() -> None:
            self._new_day(day, keep)
            if access:
                self._attempt("access", lambda: self._write_access(snapshot, day, limit))
            if bodies:
                self._attempt("HAR", lambda: self._write_har(snapshot, day, limit))

        self._queue.put(job)

    def clear(self) -> asyncio.Future[Cleared]:
        """Delete the log files, after what is already queued and before what comes next.

        Queued at once, so a caller can empty what it holds in memory in the same step.
        """
        loop = self._loop = asyncio.get_running_loop()
        done: asyncio.Future[Cleared] = loop.create_future()

        def settle(result: Cleared | Exception) -> None:
            if done.done():
                return
            if isinstance(result, Exception):
                done.set_exception(result)
            else:
                done.set_result(result)

        def job() -> None:
            try:
                result: Cleared | Exception = clear_logs(self._home, self._slug)
            except Exception as error:
                result = error
            loop.call_soon_threadsafe(settle, result)

        if self._closed:
            job()
        else:
            self._queue.put(job)
        return done

    async def flush(self) -> None:
        """Wait until everything recorded so far is on disk."""
        if self._closed:
            await asyncio.to_thread(self._thread.join)
            return
        loop = self._loop = asyncio.get_running_loop()
        done: asyncio.Future[None] = loop.create_future()

        def settle() -> None:
            if not done.done():
                done.set_result(None)

        def reached() -> None:
            loop.call_soon_threadsafe(settle)

        self._queue.put(reached)
        await done

    async def close(self) -> None:
        """Write what is queued and stop."""
        if not self._closed:
            await self.flush()
            self._closed = True
            self._queue.put(None)
        await asyncio.to_thread(self._thread.join)

    # Everything below runs on the writer thread.

    def _today(self) -> date:
        return datetime.fromtimestamp(self._clock()).date()

    def _run(self) -> None:
        self._new_day(self._today(), self.settings.keep_days)
        while True:
            try:
                job = self._queue.get(timeout=_IDLE_CHECK)
            except queue.Empty:
                self._new_day(self._today(), self.settings.keep_days)
                continue
            if job is None:
                return
            # a job must never end the thread: flush() would wait for ever
            with contextlib.suppress(Exception):
                job()

    def _new_day(self, day: date, keep_days: int) -> None:
        if self._day is not None and day <= self._day:
            return
        self._day = day
        self._attempt("retention", lambda: self._expire(day, keep_days))

    def _expire(self, today: date, keep_days: int) -> None:
        for day, path in log_files(self._home, self._slug):
            if (today - day).days >= keep_days:
                path.unlink(missing_ok=True)
        _sweep(self._folder)
        for path in self._folder.glob(".*.lock"):
            match = _LOCK_NAME.fullmatch(path.name)
            if match and (today - date.fromisoformat(match[1])).days >= keep_days:
                path.unlink(missing_ok=True)

    def _attempt(self, kind: str, action: Callable[[], None]) -> None:
        try:
            action()
        except Exception as error:
            if kind not in self._failing:
                self._failing.add(kind)
                # not str(error): it could quote what was being written
                why = getattr(error, "strerror", None) or type(error).__name__
                self._report(f"cannot write the {kind} log in {self._folder}: {why}")
        else:
            self._failing.discard(kind)

    def _report(self, message: str) -> None:
        if self._on_problem is None:
            return
        with contextlib.suppress(Exception):
            if self._loop is None:
                self._on_problem(message)
            else:
                self._loop.call_soon_threadsafe(self._on_problem, message)

    def _path(self, day: date, suffix: str) -> Path:
        self._folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        return self._folder / f"{day.isoformat()}.{suffix}"

    def _write_access(self, exchange: Exchange, day: date, limit: int) -> None:
        path = self._path(day, "log")
        line = format_line(exchange).encode("utf-8", "backslashreplace") + b"\n"
        with _file_lock(path):
            size = _size(path)
            if size and size + len(line) > limit:
                _trim(path, size, limit - len(line))
            flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0)
            with os.fdopen(os.open(path, flags, 0o600), "a+b") as file:
                if file.seek(0, os.SEEK_END):
                    file.seek(-1, os.SEEK_END)
                    if file.read(1) != b"\n":  # cut off mid-write: do not join two lines
                        line = b"\n" + line
                file.write(line)

    def _write_har(self, exchange: Exchange, day: date, limit: int) -> None:
        path = self._path(day, "har")
        value = har.entry(exchange)
        line = har.dumps(value)
        if len(line) + len(har.head()) + len(har.TAIL) > limit:
            line = har.dumps(_without_bodies(value))
        with _file_lock(path):
            har.repair(path)
            size = _size(path)
            if size and size + len(line) + 2 > limit:
                _trim(path, size, limit - len(line) - 2 - len(har.head()), head=har.head() + b"\n")
            har.append_line(path, line)


def _snapshot(exchange: Exchange) -> Exchange:
    """What is to be written, safe from the owner replacing bodies and headers afterwards."""
    return dataclasses.replace(
        exchange,
        request_headers=list(exchange.request_headers),
        response_headers=list(exchange.response_headers),
        # new Body objects around the same bytes: large ones are not copied
        request_body=copy.copy(exchange.request_body),
        response_body=copy.copy(exchange.response_body),
    )


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def _trim(path: Path, size: int, room: int, head: bytes = b"") -> None:
    """Drop the oldest half (more if need be to leave only `room` bytes), at a line boundary."""
    start = max(size - size // 2, size - max(room, 0))

    def rewrite(out: IO[bytes]) -> None:
        out.write(head)
        with path.open("rb") as source:
            source.seek(start - 1)
            source.readline()  # to the next line start; `start` itself if it is one
            shutil.copyfileobj(source, out)

    har.atomic_write(path, rewrite)


def _without_bodies(value: dict[str, Any]) -> dict[str, Any]:
    if "postData" in value["request"]:
        value["request"]["postData"].pop("_encoding", None)
        value["request"]["postData"]["text"] = ""
    content = value["response"]["content"]
    content.pop("text", None)
    content.pop("encoding", None)
    value["_truncated"] = True
    value["_note"] = "; ".join(
        filter(None, [value["_note"], "bodies left out: larger than the log size limit"])
    )
    return value

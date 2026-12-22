"""The access log: combined log format plus duration (microseconds) and verdict."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from prehole.engine.events import Exchange, HeaderList

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_SHORT = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}
_UNSHORT = {"n": "\n", "r": "\r", "t": "\t"}

_QUOTED = r'"([^"\\]*(?:\\.[^"\\]*)*)"'
_LINE = re.compile(
    rf"(\S+) \S+ (\S+) \[([^\]]+)\] {_QUOTED} (\d{{3}}|-) (\d+|-) {_QUOTED} {_QUOTED}"
    r"(?: (\d+|-))?(?: (\S+))?"
)
_TIME = re.compile(r"(\d\d)/(\w{3})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)")
_ESCAPE = re.compile(r"\\(x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8}|.)")


@dataclass(frozen=True)
class AccessEntry:
    client: str
    user: str
    time: datetime
    method: str
    target: str
    http_version: str
    status: int | None
    size: int
    referer: str
    agent: str
    duration_ms: float | None
    verdict: str


def _escape(value: str, also: str = "") -> str:
    """Reversibly escape whatever could end a field or a line."""
    out = []
    for char in value:
        if char in _SHORT:
            out.append(_SHORT[char])
        elif char.isprintable() and char not in also:
            out.append(char)
        else:
            code = ord(char)
            if code <= 0xFF:
                out.append(f"\\x{code:02x}")
            elif code <= 0xFFFF:
                out.append(f"\\u{code:04x}")
            else:
                out.append(f"\\U{code:08x}")
    return "".join(out)


def _field(value: str, also: str = "") -> str:
    """A field where "-" stands for empty."""
    if not value:
        return "-"
    return "\\x2d" if value == "-" else _escape(value, also)


def _unescape(value: str) -> str:
    def replace(match: re.Match[str]) -> str:
        code = match[1]
        if len(code) > 1:
            number = int(code[1:], 16)
            return chr(number) if number <= 0x10FFFF else match[0]
        return _UNSHORT.get(code, code)

    return _ESCAPE.sub(replace, value)


def _unfield(value: str) -> str:
    return "" if value == "-" else _unescape(value)


def _header(headers: HeaderList, name: str) -> str:
    return next((v for k, v in headers if k.lower() == name), "")


def local_time(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp).astimezone()


def format_line(exchange: Exchange) -> str:
    """One log line for a finished exchange, without the newline."""
    when = local_time(exchange.started_at)
    stamp = f"{when.day:02d}/{_MONTHS[when.month - 1]}/{when:%Y:%H:%M:%S %z}"
    request = (
        f"{_escape(exchange.method, ' ')} {_escape(exchange.target, ' ')} "
        f"HTTP/{_escape(exchange.http_version, ' ')}"
    )
    status = "-" if exchange.status is None else str(exchange.status)
    duration = "-" if exchange.duration_ms is None else str(round(exchange.duration_ms * 1000))
    return (
        f"{_field(exchange.client, ' ')} - {_field(exchange.user, ' ')} [{stamp}] "
        f'"{request}" {status} {exchange.response_body.size} '
        f'"{_field(_header(exchange.request_headers, "referer"))}" '
        f'"{_field(_header(exchange.request_headers, "user-agent"))}" '
        f"{duration} {exchange.verdict.value}"
    )


def _parse_time(text: str) -> datetime | None:
    match = _TIME.fullmatch(text)
    if not match or match[2] not in _MONTHS:
        return None
    day, month, year, hour, minute, second, sign, off_h, off_m = match.groups()
    offset = timedelta(hours=int(off_h), minutes=int(off_m))
    try:
        return datetime(
            int(year),
            _MONTHS.index(month) + 1,
            int(day),
            int(hour),
            int(minute),
            int(second),
            tzinfo=timezone(-offset if sign == "-" else offset),
        )
    except ValueError:
        return None


def parse_line(line: str) -> AccessEntry | None:
    """The entry a line describes, or None if it is not a (complete) log line."""
    match = _LINE.fullmatch(line.rstrip("\r\n"))
    if not match:
        return None
    client, user, stamp, request, status, size, referer, agent, duration, verdict = match.groups()
    when = _parse_time(stamp)
    if when is None:
        return None
    parts = request.split(" ")
    method, target, protocol = parts if len(parts) == 3 else ("", request, "")
    return AccessEntry(
        client=_unfield(client),
        user=_unfield(user),
        time=when,
        method=_unescape(method),
        target=_unescape(target),
        http_version=_unescape(protocol.removeprefix("HTTP/")),
        status=None if status == "-" else int(status),
        size=0 if size == "-" else int(size),
        referer=_unfield(referer),
        agent=_unfield(agent),
        duration_ms=None if duration in (None, "-") else int(duration) / 1000,
        verdict=verdict or "",
    )

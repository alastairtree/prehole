"""HAR 1.2 capture: a file that is valid JSON after every append, with one entry per line."""

from __future__ import annotations

import codecs
import contextlib
import json
import os
import tempfile
import zlib
from base64 import b64encode
from collections.abc import Iterator
from functools import cache
from pathlib import Path
from typing import IO, Any
from urllib.parse import parse_qsl, urlsplit

from prehole.engine.events import Body, Exchange, HeaderList
from prehole.logs.access import local_time

TAIL = b"\n]}}\n"
# a small compressed body can expand enormously
_MAX_DECODED = 64 * 1024 * 1024


@cache
def head() -> bytes:
    """How every file begins."""
    from prehole import __version__  # here: finding it out is slow, and starting is not

    creator = json.dumps({"name": "prehole", "version": __version__}).encode()
    return b'{"log":{"version":"1.2","creator":' + creator + b',"entries":['


def _header(headers: HeaderList, name: str) -> str:
    return next((v for k, v in headers if k.lower() == name), "")


def _pairs(headers: HeaderList) -> list[dict[str, str]]:
    return [{"name": name, "value": value} for name, value in headers]


def _decompress(data: bytes, encoding: str) -> bytes | None:
    """The decoded body, or None if it cannot be (entirely) decoded."""
    encoding = encoding.strip().lower()
    if encoding in ("gzip", "x-gzip"):
        windows = (31,)
    elif encoding == "deflate":
        windows = (15, -15)  # with and without the zlib header: servers send both
    else:
        return None
    for window in windows:
        out = bytearray()
        rest = data
        try:
            while rest:
                stream = zlib.decompressobj(window)
                out += stream.decompress(rest, _MAX_DECODED + 1 - len(out))
                if not stream.eof or len(out) > _MAX_DECODED:
                    return None
                rest = stream.unused_data
        except zlib.error:
            continue
        return bytes(out)
    return None


def _as_text(data: bytes, mime: str, complete: bool) -> str | None:
    """The body as text, or None if it is binary."""
    charset = "utf-8"
    for part in mime.split(";")[1:]:
        key, _, value = part.partition("=")
        if key.strip().lower() == "charset" and value:
            charset = value.strip().strip('"')
    try:
        b"".decode(charset)  # LookupError for unknown and non-text codecs
        # a truncated body may end part way through a character
        text = codecs.getincrementaldecoder(charset)().decode(data, complete)
    except (LookupError, UnicodeError, ValueError):
        return None
    return None if "\x00" in text else text


def _payload(body: Body, headers: HeaderList) -> dict[str, Any]:
    """`size`, `mimeType` and, if there is a body, `text` (and `encoding`)."""
    mime = _header(headers, "content-type")
    data = bytes(body.data)
    result: dict[str, Any] = {"size": body.size, "mimeType": mime}
    encoding = _header(headers, "content-encoding")
    complete = not body.truncated
    compressed = encoding.strip().lower() not in ("", "identity")
    if compressed and complete and data:
        decoded = _decompress(data, encoding)
        if decoded is not None:
            data = decoded
            compressed = False
            result["size"] = len(decoded)
            result["compression"] = len(decoded) - body.size
    if data:
        text = None if compressed else _as_text(data, mime, complete)
        if text is None:
            result["text"] = b64encode(data).decode()
            result["encoding"] = "base64"
        else:
            result["text"] = text
    if not complete:
        result["_truncated"] = True
    if body.broken:
        result["_broken"] = True
    return result


def entry(exchange: Exchange) -> dict[str, Any]:
    """The HAR entry for an exchange."""
    websocket = exchange.method == "WS"
    url = exchange.backend_url or (
        f"http://{_header(exchange.request_headers, 'host') or 'localhost'}{exchange.target}"
    )
    version = f"HTTP/{exchange.http_version}"
    duration = max(exchange.duration_ms or 0, 0)
    wait = duration if exchange.first_byte_ms is None else max(exchange.first_byte_ms, 0)
    wait = min(wait, duration) if exchange.duration_ms is not None else wait

    request: dict[str, Any] = {
        "method": "GET" if websocket else exchange.method,
        "url": url,
        "httpVersion": version,
        "cookies": [],
        "headers": _pairs(exchange.request_headers),
        "queryString": [
            {"name": k, "value": v}
            for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)
        ],
        "headersSize": -1,
        "bodySize": exchange.request_body.size,
    }
    if exchange.request_body.size:
        sent = _payload(exchange.request_body, exchange.request_headers)
        text = sent.get("text", "")
        post: dict[str, Any] = {"mimeType": sent["mimeType"], "params": [], "text": text}
        if "encoding" in sent:
            post["_encoding"] = sent["encoding"]
        if "compression" in sent:
            post["_compression"] = sent["compression"]
        request["postData"] = post

    result: dict[str, Any] = {
        "startedDateTime": local_time(exchange.started_at).isoformat(timespec="milliseconds"),
        "time": round(duration, 3),
        "request": request,
        "response": {
            "status": exchange.status or 0,
            "statusText": exchange.reason,
            "httpVersion": version,
            "cookies": [],
            "headers": _pairs(exchange.response_headers),
            "content": _payload(exchange.response_body, exchange.response_headers),
            "redirectURL": _header(exchange.response_headers, "location"),
            "headersSize": -1,
            "bodySize": exchange.response_body.size,
        },
        "cache": {},
        "timings": {
            "blocked": -1,
            "dns": -1,
            "connect": -1,
            "ssl": -1,
            # sending overlaps waiting (bodies are streamed), and HAR wants these three >= 0
            "send": 0,
            "wait": round(wait, 3),
            "receive": round(max(duration - wait, 0), 3),
        },
        "_target": exchange.target,
        "_client": exchange.client,
        "_user": exchange.user,
        "_verdict": exchange.verdict.value,
        "_note": exchange.note,
        "_truncated": exchange.request_body.truncated or exchange.response_body.truncated,
    }
    if exchange.retried:
        result["_retried"] = True
    if websocket:
        result["_resourceType"] = "websocket"
        result["_webSocketMessages"] = exchange.messages_in + exchange.messages_out
    return result


def dumps(value: object) -> bytes:
    """JSON on one line, as UTF-8 whatever the strings hold."""
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    try:
        return text.encode()
    except UnicodeEncodeError:  # lone surrogates, from undecodable header bytes
        return json.dumps(value, separators=(",", ":")).encode()


def parse(line: bytes) -> dict[str, Any] | None:
    """The entry on a line of the file, or None for the framing lines and broken ones."""
    line = line.strip().rstrip(b",")
    if not line.startswith(b"{") or line.startswith(b'{"log":'):
        return None
    try:
        value = json.loads(line)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def read(path: Path) -> Iterator[dict[str, Any]]:
    """The entries, oldest first, one line in memory at a time."""
    with path.open("rb") as file:
        for line in file:
            value = parse(line)
            if value is not None:
                yield value


def atomic_write(path: Path, write: Any) -> None:
    """Replace `path` with what `write(file)` produces, readable by the owner only."""
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".", suffix=".tmp")  # mode 0600
    temp = Path(name)
    try:
        with os.fdopen(handle, "wb") as file:
            write(file)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def _ends_well(file: IO[bytes], size: int) -> bool:
    if size < len(head()) + len(TAIL):
        return False
    file.seek(size - len(TAIL) - 1)
    end = file.read()
    return end[1:] == TAIL and end[:1] in (b"}", b"[")


def repair(path: Path) -> None:
    """Make a file that was cut off mid-write valid again, keeping its complete entries."""
    try:
        with path.open("rb") as file:
            if _ends_well(file, os.fstat(file.fileno()).st_size):
                return
    except FileNotFoundError:
        return

    def rewrite(out: IO[bytes]) -> None:
        out.write(head())
        separator = b"\n"
        with path.open("rb") as source:
            for line in source:
                if parse(line) is not None:
                    out.write(separator + line.strip().rstrip(b","))
                    separator = b",\n"
        out.write(TAIL)

    atomic_write(path, rewrite)


def _write_all(handle: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(handle, view) :]


def append_line(path: Path, line: bytes) -> None:
    """Add an already serialised entry, overwriting the closing brackets.

    If it cannot be written (a full disk), the file is put back as it was.
    """
    repair(path)
    handle = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
    size = os.fstat(handle).st_size
    try:
        if not size:
            _write_all(handle, head() + b"\n" + line + TAIL)
            return
        end = size - len(TAIL)
        os.lseek(handle, end - 1, os.SEEK_SET)
        separator = b"\n" if os.read(handle, 1) == b"[" else b",\n"
        try:
            _write_all(handle, separator + line + TAIL)
        except OSError:
            # the brackets first: they go where there already is room
            with contextlib.suppress(OSError):
                os.lseek(handle, end, os.SEEK_SET)
                _write_all(handle, TAIL)
            os.ftruncate(handle, size)
            raise
    except OSError:
        if not size:
            os.ftruncate(handle, 0)
        raise
    finally:
        os.close(handle)


def append(path: Path, entry: dict[str, Any]) -> None:
    append_line(path, dumps(entry))

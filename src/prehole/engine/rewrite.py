"""Streaming replacement of backend URLs and echoed credentials in responses; no I/O."""

from __future__ import annotations

import json
import re
import zlib
from collections.abc import Callable, Iterable, Iterator
from typing import Protocol
from urllib.parse import urlsplit

MASK = "[masked by prehole]"
MIN_SECRET = 8
# how far past a bare origin to look for the "@" that would make it userinfo
_USERINFO_LIMIT = 256
# characters that may follow a bare origin, yet may also be part of userinfo
_AMBIGUOUS = b"!$&()*+,;=]{}|`^\0"


class StreamFilter(Protocol):
    """Changes a body chunk by chunk."""

    def feed(self, chunk: bytes) -> bytes: ...

    def flush(self) -> bytes: ...


Matches = Callable[[bytes], Iterator[tuple[int, int, bytes]]]
Undecided = Callable[[bytes, int], int]


class _Replacer:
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


class UrlRewriter:
    """Turns URLs of the backend into URLs of the local proxy."""

    def __init__(self, backend_url: str, local_url: str):
        backend = urlsplit(backend_url)
        local = urlsplit(local_url)
        scheme = backend.scheme.lower()
        socket_scheme = "wss" if scheme == "https" else "ws"
        self._socket_scheme = socket_scheme.encode()
        self._scheme = scheme.encode()
        host = backend.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        default = 443 if scheme == "https" else 80
        port = backend.port if backend.port is not None else default
        segments = [s for s in backend.path.split("/") if s]

        rest = local_url[len(local.scheme) + 1 :]
        local_socket = "wss" if local.scheme == "https" else "ws"
        self._local = {
            self._scheme: f"{local.scheme}:{rest}".encode(),
            self._socket_scheme: f"{local_socket}:{rest}".encode(),
        }

        # the pattern starts at ":" so that the regex engine can skip quickly to candidates
        behind = "|".join(
            "(?<=" + "".join(f"[{c}{c.upper()}]" for c in name) + ":)"
            for name in (scheme, socket_scheme)
        )
        port_re = f"(?::{port})?" if port == default else f":{port}"
        base_re = "".join(rf"(?:/|\\/){re.escape(s)}" for s in segments)
        if segments:
            boundary = r"""(?=[/?#"'\\<>\s,;)\]}{&|`^\x00]|\Z)"""
        else:
            stops = r"""/?#"'\\<>\s"""
            boundary = (
                rf"(?=[{stops}{re.escape(_AMBIGUOUS.decode())}]|\Z)"
                rf"(?![^{stops}]{{0,{_USERINFO_LIMIT}}}@)"
            )
        pattern = rf":(?:{behind})(//|\\/\\/)(?i:{re.escape(host)}){port_re}{base_re}{boundary}"
        self._pattern = re.compile(pattern.encode())
        self._bare = not segments

        # every spelling of a matching URL, to recognise one that is still arriving
        ports = [f":{port}"] + ([""] if port == default else [])
        prefixes = set()
        for name in (scheme, socket_scheme):
            for slashes in ("//", "\\/\\/"):
                for port_text in ports:
                    for slash in ("/", "\\/"):
                        base = "".join(slash + s for s in segments)
                        prefixes.add(f"{name}:{slashes}{host}{port_text}{base}".lower().encode())
        self._prefixes = tuple(prefixes)
        self._window = max(map(len, self._prefixes)) + _USERINFO_LIMIT + 1
        first = {p[:1] for p in self._prefixes}
        self._first = re.compile(b"(?i)[" + b"".join(first) + b"]")

    def _matches(self, data: bytes) -> Iterator[tuple[int, int, bytes]]:
        for match in self._pattern.finditer(data):
            colon = match.start()
            name = self._socket_scheme
            if data[max(colon - len(name), 0) : colon].lower() != name:
                name = self._scheme
            replacement = self._local[name]
            if match[1] != b"//":
                replacement = replacement.replace(b"/", b"\\/")
            yield colon - len(name), match.end(), replacement

    def _undecided(self, data: bytes, start: int) -> int:
        for found in self._first.finditer(data, max(start, len(data) - self._window)):
            position = found.start()
            tail = data[position:].lower()
            for prefix in self._prefixes:
                if prefix.startswith(tail):
                    return position
                if not (self._bare and tail.startswith(prefix)):
                    continue
                after = tail[len(prefix) :]
                if (
                    after[0] in _AMBIGUOUS
                    and len(after) <= _USERINFO_LIMIT
                    and not re.search(rb"""[/?#"'\\<>\s@]""", after)
                ):
                    return position
        return len(data)

    def stream(self) -> StreamFilter:
        return _Replacer(self._matches, self._undecided)

    def text(self, value: str) -> str:
        """Rewrite a whole string, such as a header value."""
        return _apply(self.stream(), value)


class Masker:
    """Blanks out credentials that a response echoes."""

    def __init__(self, credentials: Iterable[str]):
        spellings: set[bytes] = set()
        for credential in credentials:
            if len(credential) < MIN_SECRET:
                continue
            escaped = json.dumps(credential)[1:-1]
            for spelling in (credential, escaped, escaped.replace("/", "\\/")):
                spellings.add(spelling.encode("utf-8", "surrogateescape"))
        self._spellings = sorted(spellings, key=len, reverse=True)
        self._pattern = re.compile(b"|".join(map(re.escape, self._spellings)) or rb"(?!)")

    def __bool__(self) -> bool:
        return bool(self._spellings)

    def __repr__(self) -> str:
        return f"Masker({len(self._spellings)} spellings)"

    def _matches(self, data: bytes) -> Iterator[tuple[int, int, bytes]]:
        for match in self._pattern.finditer(data):
            yield match.start(), match.end(), MASK.encode()

    def _undecided(self, data: bytes, start: int) -> int:
        earliest = len(data)
        for spelling in self._spellings:
            position = data.find(spelling[:1], max(start, len(data) - len(spelling) + 1))
            while 0 <= position < earliest:
                if spelling.startswith(data[position:]):
                    earliest = position
                    break
                position = data.find(spelling[:1], position + 1)
        return earliest

    def stream(self) -> StreamFilter:
        return _Replacer(self._matches, self._undecided)

    def text(self, value: str) -> str:
        return _apply(self.stream(), value)


def _apply(stream: StreamFilter, value: str) -> str:
    data = value.encode("utf-8", "surrogateescape")
    return (stream.feed(data) + stream.flush()).decode("utf-8", "surrogateescape")


class Decoder:
    """Undoes a gzip or deflate Content-Encoding as the body arrives."""

    def __init__(self, encoding: str = "identity"):
        self._encoding = encoding
        self._engine: zlib._Decompress | None = None
        self._head = b""  # deflate: too few bytes yet to tell zlib-wrapped from raw
        self._members = 0

    @classmethod
    def for_encoding(cls, content_encoding: str | None) -> Decoder | None:
        """A decoder for the header value, or None when the body cannot be decoded."""
        name = (content_encoding or "").strip().lower() or "identity"
        name = "gzip" if name == "x-gzip" else name
        return cls(name) if name in ("identity", "gzip", "deflate") else None

    def feed(self, chunk: bytes) -> bytes:
        if self._encoding == "identity":
            return chunk
        data = self._head + chunk
        self._head = b""
        out: list[bytes] = []
        while data:
            if self._engine is None:
                if self._members and not data.strip(b"\0"):
                    break  # zero padding after the end
                if self._members and self._encoding == "deflate":
                    raise ValueError("corrupt deflate data: bytes after the end")
                if self._encoding == "gzip":
                    self._engine = zlib.decompressobj(16 + zlib.MAX_WBITS)
                elif len(data) < 2:
                    self._head = data
                    break
                else:
                    wrapped = data[0] & 0x0F == 8 and int.from_bytes(data[:2]) % 31 == 0
                    self._engine = zlib.decompressobj(zlib.MAX_WBITS if wrapped else -15)
            try:
                out.append(self._engine.decompress(data))
            except zlib.error as error:
                raise ValueError(f"corrupt {self._encoding} data: {error}") from None
            data = b""
            if self._engine.eof:
                data = self._engine.unused_data
                self._engine = None
                self._members += 1
        return b"".join(out)

    def flush(self) -> bytes:
        if self._engine is not None or self._head:
            raise ValueError(f"truncated {self._encoding} data")
        return b""


def _media_type(content_type: str) -> str:
    return content_type.split(";", 1)[0].strip().lower()


def is_rewritable(content_type: str) -> bool:
    """Whether URLs are rewritten in a body of this type (JSON and its relatives)."""
    kind = _media_type(content_type)
    return kind in ("application/json", "application/x-ndjson") or kind.endswith("+json")


def is_text(content_type: str) -> bool:
    """Whether a body of this type is text, so can be searched for credentials."""
    kind = _media_type(content_type)
    return (
        is_rewritable(content_type)
        or kind.startswith("text/")
        or kind.endswith("+xml")
        or kind
        in (
            "application/xml",
            "application/javascript",
            "application/x-www-form-urlencoded",
            "application/yaml",
            "application/x-yaml",
            "application/graphql",
        )
    )

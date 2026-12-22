"""Streaming changes to response bodies: decoding them and replacing backend URLs; no I/O."""

from __future__ import annotations

import re
import zlib
from collections.abc import Iterator
from urllib.parse import urlsplit

from .masker import MASK, MIN_SECRET, Masker
from .replacer import Replacer, StreamFilter, apply

# how far past a bare origin to look for the "@" that would make it userinfo
_USERINFO_LIMIT = 256
__all__ = ["MASK", "MIN_SECRET", "Decoder", "Masker", "UrlRewriter", "is_rewritable", "is_text"]

_PIECE = 64 * 1024  # most that is decompressed in one step
_MAX_LAYERS = 3
# characters that may follow a bare origin, yet may also be part of userinfo
_AMBIGUOUS = b"!$&()*+,;=]{}|`^\0"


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
        return Replacer(self._matches, self._undecided)

    def text(self, value: str) -> str:
        """Rewrite a whole string, such as a header value."""
        return apply(self.stream(), value)


class Decoder:
    """Undoes gzip and deflate Content-Encodings as the body arrives."""

    def __init__(self, encoding: str = "identity"):
        self._encoding = encoding
        self._inner: Decoder | None = None  # for the encoding applied before this one
        self._engine: zlib._Decompress | None = None
        self._head = b""  # deflate: too few bytes yet to tell zlib-wrapped from raw
        self._members = 0

    @classmethod
    def for_encoding(cls, content_encoding: str | None) -> Decoder | None:
        """A decoder for the header value, or None when the body cannot be decoded."""
        names = []
        for name in (content_encoding or "").split(","):
            name = name.strip().lower()
            name = "gzip" if name == "x-gzip" else name
            if name not in ("", "identity", "gzip", "deflate"):
                return None
            if name in ("gzip", "deflate"):
                names.append(name)
        if len(names) > _MAX_LAYERS:
            return None
        decoder = None
        for name in names:  # listed in the order applied, so the last is undone first
            outer = cls(name)
            outer._inner = decoder
            decoder = outer
        return decoder or cls()

    @property
    def ended(self) -> bool:
        """Whether what was fed so far is complete, and not cut part way."""
        if self._encoding != "identity" and (self._engine is not None or not self._members):
            return False
        return self._inner is None or self._inner.ended

    @property
    def begun(self) -> bool:
        """Whether one complete part has been decoded: what follows may be no part of it."""
        return self._members > 0

    def pieces(self, chunk: bytes) -> Iterator[bytes]:
        """Decode, a bounded amount at a time, however well the input was compressed."""
        for piece in self._own(chunk):
            if self._inner is None:
                yield piece
            else:
                yield from self._inner.pieces(piece)

    def feed(self, chunk: bytes) -> bytes:
        return b"".join(self.pieces(chunk))

    def _own(self, chunk: bytes) -> Iterator[bytes]:
        if self._encoding == "identity":
            if chunk:
                yield chunk
            return
        data = self._head + chunk
        self._head = b""
        while data:
            if self._engine is None:
                if self._members and not data.strip(b"\0"):
                    return  # zero padding after the end
                if self._members and self._encoding == "deflate":
                    raise ValueError("corrupt deflate data: bytes after the end")
                if self._encoding == "gzip":
                    self._engine = zlib.decompressobj(16 + zlib.MAX_WBITS)
                elif len(data) < 2:
                    self._head = data
                    return
                else:
                    wrapped = data[0] & 0x0F == 8 and int.from_bytes(data[:2]) % 31 == 0
                    self._engine = zlib.decompressobj(zlib.MAX_WBITS if wrapped else -15)
            engine = self._engine
            try:
                piece = engine.decompress(data, _PIECE)
            except zlib.error as error:
                raise ValueError(f"corrupt {self._encoding} data: {error}") from None
            data = engine.unconsumed_tail
            if engine.eof:
                data = engine.unused_data
                self._engine = None
                self._members += 1
            if piece:
                yield piece
            # a full piece may leave more output inside the engine, with no input left
            while self._engine is engine and not data and len(piece) == _PIECE:
                piece = engine.decompress(b"", _PIECE)
                if engine.eof:
                    data = engine.unused_data
                    self._engine = None
                    self._members += 1
                if piece:
                    yield piece

    def flush(self) -> bytes:
        if self._engine is not None or self._head:
            raise ValueError(f"truncated {self._encoding} data")
        return b"" if self._inner is None else self._inner.flush()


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

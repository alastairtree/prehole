"""Header bytes that are not UTF-8 cross unchanged.

aiohttp reads them as lone surrogates, and then drops or refuses those when writing. This puts
them back as the bytes they were; anything else is serialised by aiohttp as before.
"""

from __future__ import annotations

import re

from aiohttp import http_writer
from multidict import CIMultiDict

_SURROGATE = re.compile("[\\ud800-\\udfff]")
_CONTROL = re.compile("[\\x00-\\x08\\x0a-\\x1f\\x7f]")
# private to aiohttp: without it such headers are lost, and all else works
_original = getattr(http_writer, "_serialize_headers", None)


def has_control(text: str) -> bool:
    """Whether text holds a character no header or reason phrase may."""
    return _CONTROL.search(text) is not None


def clean(text: str) -> str:
    """Text fit to publish and write to logs: undecodable bytes become U+FFFD."""
    if text.isascii():
        return text
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _serialize(status_line: str, headers: CIMultiDict[str]) -> bytes:
    texts = [status_line, *(f"{name}: {value}" for name, value in headers.items())]
    if _original and all(text.isascii() or not _SURROGATE.search(text) for text in texts):
        return _original(status_line, headers)
    if any(has_control(text) for text in texts):
        raise ValueError("Forbidden control character detected in headers.")
    return "\r\n".join([*texts, "", ""]).encode("utf-8", "surrogateescape")


if _original:
    http_writer._serialize_headers = _serialize

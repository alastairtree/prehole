"""Why a request could not be sent through a tunnel."""

from __future__ import annotations

import aiohttp


class TunnelError(aiohttp.ClientConnectionError):
    """A sentence about the tunnel or the far end; `code` is what a tool is told."""

    def __init__(self, message: str, code: str = "tunnel_down") -> None:
        super().__init__(message)
        self.message = message
        self.code = code

    def __str__(self) -> str:
        return self.message


def clean_block(text: object, limit: int = 1000) -> str:
    """Words from a server, made safe to show, with its line breaks: a menu needs them."""
    lines = str(text).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    kept = ["".join(c if c.isprintable() else " " for c in line).rstrip() for line in lines]
    return "\n".join(kept).strip()[:limit]


def clean(text: object, limit: int = 200) -> str:
    """Words from a server, made safe to show on one line."""
    line = "".join(c if c.isprintable() else " " for c in str(text))
    return " ".join(line.split())[:limit]

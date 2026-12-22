"""Responses: the ones prehole makes itself, and the shell a backend's response is relayed in."""

from __future__ import annotations

import json

from aiohttp import web
from aiohttp.web_protocol import RequestHandler

from . import wire  # noqa: F401 - installs the header serialiser


def error(status: int, code: str, message: str, **extra: str) -> web.Response:
    """A refusal or failure of prehole's own, marked so it cannot pass for the backend's."""
    body = json.dumps({"error": code, "message": message, **extra}).encode()
    return OwnResponse(
        status=status,
        body=body,
        headers={"Content-Type": "application/json", "X-Prehole-Error": code},
    )


class Relay(web.StreamResponse):
    """A streamed response that carries the backend's headers and none of aiohttp's."""

    async def _prepare_headers(self) -> None:
        had = {name for name in ("Content-Type", "Server") if name in self.headers}
        await super()._prepare_headers()
        for name in ("Content-Type", "Server"):
            if name not in had:
                self.headers.popall(name, None)


class OwnResponse(web.Response):
    """`web.Response` without the Server header."""

    async def _prepare_headers(self) -> None:
        await super()._prepare_headers()
        self.headers.popall("Server", None)


class _Connection(RequestHandler):
    """Answers what cannot be parsed as prehole's own error, naming no software."""

    def handle_error(self, request, status=500, exc=None, message=None):
        if request.writer.output_size > 0:
            raise ConnectionError("a response is already on its way")
        code = "bad_request" if status < 500 else "internal"
        response = error(status, code, "The request could not be read")
        response.force_close()
        return response


class Server(web.Server):
    def __call__(self) -> RequestHandler:
        return _Connection(self, loop=self._loop, **self._kwargs)

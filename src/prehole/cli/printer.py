"""One line per request, for `up`, `exec --show` and `logs`."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING

from prehole import style
from prehole.cli.common import emit, printable, styled

if TYPE_CHECKING:
    from prehole.engine.events import Exchange
    from prehole.logs.access import AccessEntry


def _line(
    when: str,
    method: str,
    status: int | None,
    duration: float | None,
    target: str,
    size: int,
    verdict: str,
    why: str,
    slug: str,
    err: bool,
) -> None:
    colour = style.ROSE if verdict in ("denied", "unauthorized", "error") else style.GOLD
    outcome = "" if verdict in ("forwarded", "") else verdict
    if why:
        outcome = f"{outcome or 'note'}: {why}"
    parts: list[str | tuple[str, str]] = [(when, style.MUTED), "  "]
    if slug:
        parts += [(slug, style.MUTED), "  "]
    parts += [
        (f"{printable(method):<7}", style.method_style(method)),
        " ",
        (f"{status or '-':<3}", style.status_style(status)),
        " ",
        (f"{style.human_ms(duration):>7}", style.MUTED),
        "  ",
        printable(target),
        "  ",
        (style.human_bytes(size), style.MUTED),
    ]
    if outcome:
        parts += ["  ", (printable(outcome), colour)]
    emit(styled(*parts), err=err)


def exchange_line(exchange: Exchange, *, slug: bool = False, err: bool = False) -> None:
    _line(
        time.strftime("%H:%M:%S", time.localtime(exchange.started_at)),
        exchange.method,
        exchange.status,
        exchange.duration_ms,
        exchange.target,
        exchange.response_body.size,
        exchange.verdict.value,
        exchange.note,
        exchange.profile if slug else "",
        err,
    )


def entry_line(entry: AccessEntry) -> None:
    _line(
        entry.time.strftime("%H:%M:%S"),
        entry.method,
        entry.status,
        entry.duration_ms,
        entry.target,
        entry.size,
        entry.verdict,
        "",
        "",
        False,
    )


def exchange_json(exchange: Exchange) -> str:
    """The exchange as one line of JSON; headers and bodies are left to the HAR log."""
    return json.dumps(
        {
            "profile": exchange.profile,
            "id": exchange.id,
            "started_at": exchange.started_at,
            "method": exchange.method,
            "target": exchange.target,
            "status": exchange.status,
            "duration_ms": exchange.duration_ms,
            "request_bytes": exchange.request_body.size,
            "response_bytes": exchange.response_body.size,
            "verdict": exchange.verdict.value,
            "note": exchange.note,
            "user": exchange.user,
            "client": exchange.client,
            "backend_url": exchange.backend_url,
            "retried": exchange.retried,
        }
    )

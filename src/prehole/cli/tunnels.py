"""`prehole tunnel`: open one, answer what it asks, and say whether the backend is there."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Annotated

import typer

from prehole import style
from prehole.cli.common import (
    CliError,
    Name,
    emit,
    interactive,
    open_store,
    pick,
    printable,
    styled,
)

if TYPE_CHECKING:
    from prehole.profile import Profile
    from prehole.store import Store
    from prehole.tunnel.check import CheckResult


async def _check(store: Store, slug: str, profile: Profile, ask: bool) -> CheckResult:
    from prehole.cli.ask import terminal_asker
    from prehole.secrets import Secrets
    from prehole.tunnel import TunnelPool
    from prehole.tunnel.check import check

    def keep(name: str, value: str) -> None:
        def change(secrets: Secrets) -> None:
            secrets.values[name] = value

        store.update_secrets(slug, change)

    pool = TunnelPool(terminal_asker if ask else None)
    lease = pool.lease(
        profile.tunnel,
        store.home,
        slug=slug,
        connect_timeout=profile.backend.connect_timeout,
        secrets=lambda: store.secrets(slug).values,
        save=keep,
    )
    try:
        if ask:  # a person at a terminal: what was refused before is worth another go
            lease.retry()
        return await check(lease, profile.url, profile.backend)
    finally:
        await pool.close()


def tunnel(
    name: Name = None,
    check: Annotated[
        bool, typer.Option("--check", help="Ask nothing; exit 1 if it does not work.")
    ] = False,
) -> None:
    """Try a proxy's tunnel, answering what it asks: host key, password, one-time code."""
    store = open_store()
    slug = pick(store, name)
    profile = store.load(slug)
    via = profile.tunnel.via
    if not via:
        raise CliError(f"{slug} has no tunnel: prehole set {slug} tunnel.via=user@host")
    result = asyncio.run(_check(store, slug, profile, not check and interactive()))
    status = result.status
    if status.state.value != "open":
        word = status.state.value.replace("_", " ")
        detail = printable(status.detail)
        emit(styled((style.FAILED, style.ROSE), f" {word}  {printable(via)}  ", detail))
        raise typer.Exit(1)
    far = printable(status.host)
    took = "" if status.latency_ms is None else f"  {style.human_ms(status.latency_ms)}"
    emit(styled((style.RUNNING, style.TEAL), f" open  {printable(via)}", (took, style.MUTED)))
    where = printable(profile.url)
    emit(f"Requests come out of {far}: {where} is looked up and reached from there.")
    if result.answers:
        emit(f"The backend answers from there ({printable(result.detail)}).")
    else:
        detail = printable(result.detail)
        emit(styled((style.FAILED, style.ROSE), " The backend does not answer: ", detail))
        raise typer.Exit(1)

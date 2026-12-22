"""Running proxies and pointing tools at them: up and env."""

from __future__ import annotations

import asyncio
import os
import re
import shlex
import signal
import sys
from enum import StrEnum
from typing import TYPE_CHECKING, Annotated

import typer

from prehole import style
from prehole.cli.common import (
    CliError,
    Name,
    complain,
    emit,
    local_url,
    note,
    open_store,
    pick,
    printable,
    running,
    styled,
)
from prehole.cli.printer import exchange_json, exchange_line

if TYPE_CHECKING:
    from prehole.engine.server import ProxyServer
    from prehole.profile import Profile
    from prehole.store import Store

_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


def client_env(store: Store, slug: str, profile: Profile, url: str) -> dict[str, str]:
    """The variables for tools, for a proxy at `url` that is not one of ours."""
    from urllib.parse import urlsplit

    from prehole.engine.events import Bus
    from prehole.engine.server import ProxyServer

    profile = profile.model_copy(deep=True)
    profile.listen.port = urlsplit(url).port or profile.listen.port
    env = ProxyServer(slug, profile, store.secrets(slug), store.home, Bus()).client_env()
    for key in env:
        if not _ENV_NAME.match(key):
            raise CliError(f"{slug} sets {key!r}, which is not a variable name")
    return env


def _banner(proxy: ProxyServer, err: bool) -> None:
    profile = proxy.profile
    flags = f"  {style.READ_ONLY} read-only" if profile.policy.read_only else ""
    emit(
        styled(
            (style.RUNNING, style.TEAL),
            " ",
            (printable(profile.name), style.AMBER),
            "  ",
            proxy.url,
            " → ",
            printable(profile.url),
            (flags, style.GOLD),
        ),
        err=err,
    )
    emit(
        styled(
            "    ",
            (f'prehole exec {proxy.slug} -- <command>   or   eval "$(prehole env ', style.MUTED),
            (f'{proxy.slug})"', style.MUTED),
        ),
        err=err,
    )
    if profile.local_auth.mode != "none":
        emit(styled("    ", (f"prehole creds {proxy.slug}", style.MUTED)), err=err)
    if proxy.authenticator.status().state.value == "sign-in":
        text = f"{style.NEEDS_SIGN_IN} not signed in: prehole login {proxy.slug}"
        emit(styled("    ", (text, style.GOLD)), err=err)


async def _up(store: Store, only: list[str] | None, quiet: bool, as_json: bool) -> None:
    from prehole.engine.events import Event, EventKind
    from prehole.engine.server import ProxyState
    from prehole.engine.supervisor import Supervisor

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # Windows
            signal.signal(sig, lambda *_: loop.call_soon_threadsafe(stop.set))

    supervisor = Supervisor(store, only=only)

    def show(event: Event) -> None:
        if event.kind is EventKind.FINISHED and event.exchange and not quiet:
            if as_json:
                print(exchange_json(event.exchange), flush=True)
            else:
                exchange_line(event.exchange, slug=len(supervisor.proxies) > 1)
        elif event.kind in (EventKind.PROXY, EventKind.TOKEN):
            note(printable(f"{event.profile}: {event.message}" if event.profile else event.message))

    try:
        await supervisor.start()
        up_ = [p for p in supervisor.proxies.values() if p.state is ProxyState.RUNNING]
        for proxy in supervisor.proxies.values():
            if proxy.state is ProxyState.ERROR:
                complain(f"{proxy.slug}: {proxy.error}")
        for entry in supervisor.broken:
            complain(entry.error)
        if not up_:
            raise CliError("nothing to run: see prehole ls")
        for proxy in up_:
            _banner(proxy, err=as_json)
        note("Ctrl-C to stop.")
        supervisor.bus.subscribe(show)
        await stop.wait()
    finally:
        await supervisor.close()


def up(
    names: Annotated[list[str] | None, typer.Argument(help="Default: every enabled one.")] = None,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="No line per request.")] = False,
    as_json: Annotated[bool, typer.Option("--json", help="One JSON object per request.")] = False,
) -> None:
    """Run proxies here until Ctrl-C."""
    store = open_store()
    only = [store.resolve(n) for n in names] if names else None
    asyncio.run(_up(store, only, quiet, as_json))


class Shell(StrEnum):
    bash = "bash"
    zsh = "zsh"
    fish = "fish"
    powershell = "powershell"
    dotenv = "dotenv"


def _export(shell: Shell, name: str, value: str) -> str:
    if shell is Shell.fish:
        escaped = value.replace("\\", "\\\\").replace("'", "\\'")
        return f"set -gx {name} '{escaped}';"
    if shell is Shell.powershell:
        # PowerShell also ends a single quoted string at the typographic quotes
        escaped = re.sub("(['‘’‚‛])", r"\1\1", value)
        return f"$env:{name} = '{escaped}'"
    if shell is Shell.dotenv:
        escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
        escaped = escaped.replace("\n", "\\n").replace("\r", "\\r")
        return f'{name}="{escaped}"'
    return f"export {name}={shlex.quote(value)}"


def env(
    name: Name = None,
    shell: Annotated[Shell | None, typer.Option("--shell", help="Default: from $SHELL.")] = None,
) -> None:
    """Print the variables that point tools at a proxy: eval "$(prehole env NAME)"."""
    store = open_store()
    slug = pick(store, name)
    profile = store.load(slug)
    live = running(store.home, slug)
    url = live[1] if live else local_url(profile)
    if not url:
        raise CliError(f"{slug} picks its port when it starts: run prehole up {slug} first")
    if shell is None:
        current = os.path.basename(os.environ.get("SHELL", ""))  # noqa: PTH119
        if current in Shell.__members__:
            shell = Shell[current]
        else:
            shell = Shell.powershell if os.name == "nt" else Shell.bash
    for key, value in client_env(store, slug, profile, url).items():
        print(_export(shell, key, value))
    if not live:
        sys.stdout.flush()
        note(f"# {slug} is not running yet: prehole up {slug}")

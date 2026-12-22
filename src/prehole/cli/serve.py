"""Running proxies and pointing tools at them: up and env."""

from __future__ import annotations

import asyncio
import contextlib
import io
import ipaddress
import re
import signal
import sys
from typing import TYPE_CHECKING, Annotated

import typer

from prehole import style
from prehole.cli.common import (
    CliError,
    Name,
    UsageError,
    complain,
    emit,
    interactive,
    local_url,
    note,
    open_store,
    pick,
    printable,
    running,
    styled,
)
from prehole.cli.printer import exchange_json, exchange_line
from prehole.shell import Shell, assignments, current

if TYPE_CHECKING:
    from prehole.engine.server import ClientVars, ProxyServer
    from prehole.profile import Profile
    from prehole.store import Store

_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_HOST_NAME = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,252})\Z")


def client_env(
    store: Store, slug: str, profile: Profile, url: str, host: str = "127.0.0.1"
) -> ClientVars:
    """The variables for tools, for a proxy at `url` that is not one of ours."""
    from urllib.parse import urlsplit

    from prehole.engine.events import Bus
    from prehole.engine.server import ProxyServer

    profile = profile.model_copy(deep=True)
    profile.listen.port = urlsplit(url).port or profile.listen.port
    proxy = ProxyServer(slug, profile, store.secrets(slug), store.home, Bus())
    env = proxy.client_vars(host)
    for key in (*env.tool, *env.exec_only):
        if not _ENV_NAME.match(key):
            raise CliError(f"{slug} sets {key!r}, which is not a variable name")
    return env


def _host(text: str) -> str:
    """A host name or IP address as given to --host, without port or brackets."""
    bare = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    with contextlib.suppress(ValueError):
        if "%" not in bare:
            return str(ipaddress.ip_address(bare))
    if _HOST_NAME.match(text):
        return text
    raise UsageError("--host takes a host name or an IP address, without a port")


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
    if status := proxy.tunnel_status():
        opened = status.state.value == "open"
        glyph = (style.RUNNING, style.TEAL) if opened else (style.OFF, style.GOLD)
        took = "" if status.latency_ms is None else f"  {style.human_ms(status.latency_ms)}"
        why = f"  {status.detail}" if status.detail else ""
        state = status.state.value.replace("_", " ")
        line = f" via {status.host}  {state}{took}{why}"
        emit(styled("    ", glyph, (printable(line), style.MUTED)), err=err)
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


async def _unless(stop: asyncio.Event, waits: list) -> None:
    """Await them all, unless Ctrl-C comes first."""
    if not waits:
        return
    both = [asyncio.ensure_future(asyncio.gather(*waits)), asyncio.ensure_future(stop.wait())]
    _, pending = await asyncio.wait(both, return_when=asyncio.FIRST_COMPLETED)
    for task in pending:
        task.cancel()
    await asyncio.gather(*pending, return_exceptions=True)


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
    if interactive():
        from prehole.cli.ask import terminal_asker

        supervisor.tunnels.asker = terminal_asker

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
        if interactive():  # ask what there is to ask before the banners
            tunnelled = [p.tunnel.ready() for p in up_ if p.tunnel]
            await _unless(stop, tunnelled)
            if stop.is_set():
                return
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


def env(
    name: Name = None,
    shell: Annotated[Shell | None, typer.Option("--shell", help="Default: the one in use.")] = None,
    host: Annotated[
        str,
        typer.Option("--host", help="How the tool reaches this machine, from WSL or a container."),
    ] = "127.0.0.1",
) -> None:
    """Print the variables that point tools at a proxy: eval "$(prehole env NAME)"."""
    from prehole.engine.localauth import accepted_name

    store = open_store()
    slug = pick(store, name)
    profile = store.load(slug)
    host = _host(host)
    live = running(store.home, slug)
    url = live[1] if live else local_url(profile)
    if not url:
        raise CliError(f"{slug} picks its port when it starts: run prehole up {slug} first")
    kind = shell or current()
    variables = client_env(store, slug, profile, url, host)
    try:
        lines = assignments(variables.shell, kind)
    except ValueError as error:
        raise CliError(str(error)) from None
    # a shell in WSL reads a Windows prehole, and would keep a \r as part of every value
    if kind is not Shell.powershell and isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(newline="\n")
    for line in lines:
        print(line)
    sys.stdout.flush()
    named = f"[{host}]" if ":" in host else host.lower()
    containers = profile.local_auth.mode != "none"
    if not (profile.listen.external or accepted_name(named, containers=containers)):
        note(
            f"# {slug} only answers to that name when other machines may connect (listen.external)"
        )
    if not live:
        note(f"# {slug} is not running yet: prehole up {slug}")

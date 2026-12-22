"""`prehole exec`: a command with a proxy beside it."""

from __future__ import annotations

import asyncio
import contextlib
import os
import shutil
import signal
import sys
from collections import Counter
from typing import TYPE_CHECKING, Annotated, Any

import typer
from typer.core import TyperCommand

from prehole.cli.common import (
    CliError,
    UsageError,
    complain,
    interactive,
    note,
    open_store,
    pick,
    running,
)
from prehole.cli.printer import exchange_line
from prehole.cli.serve import client_env

if TYPE_CHECKING:
    from prehole.engine.server import ClientVars
    from prehole.profile import Profile
    from prehole.store import Store


class ExecCommand(TyperCommand):
    """Everything after `--` is the command, so NAME can still be left out."""

    def parse_args(self, ctx: Any, args: list[str]) -> list[str]:
        after: list[str] | None = None
        if "--" in args:
            cut = args.index("--")
            args, after = args[:cut], args[cut + 1 :]
        rest = super().parse_args(ctx, args)
        ctx.meta["after"] = after
        return rest


async def _sign_in_first(store: Store, slug: str, profile: Profile) -> None:
    if profile.oauth is None or profile.oauth.flow != "browser":
        return
    from prehole.auth.oauth import OAuthAuthenticator

    if OAuthAuthenticator(slug, store).status().state.value != "sign-in":
        return
    if not interactive():
        complain(f"not signed in, so requests will fail: prehole login {slug}")
        return
    from prehole.auth.login import login

    def show(url: str) -> None:
        note(f"Sign in to carry on: {url}")

    from prehole.cli.ask import terminal_asker
    from prehole.tunnel import TunnelPool

    await login(slug, store, on_url=show, tunnels=TunnelPool(terminal_asker))


def _summary(counts: Counter[str], verdicts: Counter[str]) -> str:
    total = sum(counts.values())
    if not total:
        return "no requests came through"
    parts = [f"{total} request{'s' if total != 1 else ''}"]
    parts.append(" ".join(f"{n} {method}" for method, n in counts.most_common()))
    labels = (
        ("denied", "denied"),
        ("unauthorized", "unauthorized"),
        ("sign-in", "without sign-in"),
        ("error", "failed"),
    )
    parts += [f"{verdicts[key]} {label}" for key, label in labels if verdicts[key]]
    return ", ".join(parts)


async def _run(command: list[str], env: dict[str, str]) -> int:
    """Run the command beside the proxy, passing on the signals meant for it."""
    loop = asyncio.get_running_loop()
    process: asyncio.subprocess.Process | None = None
    early: list[int] = []

    def typed_at_terminal() -> bool:
        # Ctrl-C reaches the whole foreground group: passing it on would deliver it twice
        try:
            with open("/dev/tty") as tty:  # noqa: PTH123
                return os.tcgetpgrp(tty.fileno()) == os.getpgrp()
        except OSError:
            return False

    def forward(sig: int) -> None:
        if sig in (signal.SIGINT, getattr(signal, "SIGQUIT", None)) and typed_at_terminal():
            return
        if process is None:
            early.append(sig)
        elif process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                process.send_signal(sig)

    if os.name == "posix":
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
            loop.add_signal_handler(sig, forward, sig)
    else:
        signal.signal(signal.SIGINT, lambda *_: None)  # the console sends it to the child too

    program = shutil.which(command[0], path=env.get("PATH")) or command[0]
    sys.stdout.flush()
    try:
        process = await asyncio.create_subprocess_exec(program, *command[1:], env=env)
    except FileNotFoundError:
        complain(f"{command[0]}: command not found")
        return 127
    except OSError as error:
        complain(f"cannot run {command[0]}: {error.strerror}")
        return 126
    for sig in early:
        forward(sig)
    code = await process.wait()
    return code if code >= 0 else 128 - code


def _environment(client: ClientVars, profile: Profile, program: str, url: str) -> dict[str, str]:
    """This process's environment with the proxy's variables, for one command."""
    from prehole.recipes import kept_from

    skipped, away = kept_from(profile, program)
    exec_only = {name: value for name, value in client.exec_only.items() if name not in skipped}
    env = dict(os.environ)
    for name in away:
        env.pop(name, None)
    env |= client.shell
    through = exec_only.get("HTTP_PROXY") == url  # prehole is the command's HTTP proxy
    if through and url.startswith("https:") and profile.listen.cert == "auto":
        complain(f"{program} may not trust this proxy's certificate: turn off its https setting")
    if through:
        # curl reads only the lower case one, so a person's own must not stay
        _drop(env, "http_proxy")
        env["HTTP_PROXY"] = url
        if os.name != "nt":
            env["http_proxy"] = url
    env.update({n: v for n, v in exec_only.items() if not (through and n == "HTTP_PROXY")})

    # a corporate proxy must not be asked to reach this machine
    names = ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
    if any(env.get(n) for n in names):
        # both spellings say the same: tools differ in which one they read first
        said = f"{env.get('NO_PROXY', '')},{env.get('no_proxy', '')}"
        kept = [p.strip() for p in said.split(",") if p.strip()]
        if through:
            # "localhost" covers *.localhost, which would send the tool straight past prehole
            if "*" in kept:  # "no proxy at all": keep it that way for everything else
                for other in ("https_proxy", "all_proxy"):
                    _drop(env, other)
            kept = [p for p in kept if p != "*" and not _covers_localhost(p)]
            local = ["127.0.0.1", "::1"]
        else:
            local = ["127.0.0.1", "localhost"]
        _drop(env, "no_proxy")  # Windows has one variable whatever the case
        value = ",".join(dict.fromkeys([*kept, *local]))
        for name in ("NO_PROXY",) if os.name == "nt" else ("NO_PROXY", "no_proxy"):
            env[name] = value
    return env


def _drop(env: dict[str, str], name: str) -> None:
    for key in [k for k in env if k.lower() == name]:
        del env[key]


def _covers_localhost(entry: str) -> bool:
    host = entry.lower().removeprefix("*")
    if host.count(":") == 1:
        host = host.partition(":")[0]
    host = host.strip(".")
    return host == "localhost" or host.endswith(".localhost")


async def _exec(store: Store, slug: str, command: list[str], show: bool, quiet: bool) -> int:
    profile = store.load(slug)
    await _sign_in_first(store, slug, profile)
    if live := running(store.home, slug):
        pid, url = live
        code = await _run(
            command, _environment(client_env(store, slug, profile, url), profile, command[0], url)
        )
        if not quiet:
            note(
                f"prehole: used the proxy already running (pid {pid}); "
                f"its traffic: prehole logs {slug}"
            )
        return code

    from prehole.engine.events import Event, EventKind
    from prehole.engine.server import ProxyState
    from prehole.engine.supervisor import Supervisor

    counts: Counter[str] = Counter()
    verdicts: Counter[str] = Counter()

    def watch(event: Event) -> None:
        if event.kind is EventKind.FINISHED and event.exchange:
            counts[event.exchange.method] += 1
            verdicts[event.exchange.verdict.value] += 1
            if show and not quiet:
                exchange_line(event.exchange, err=True)

    # a proxy of its own, so that commands run side by side never depend on each other
    supervisor = Supervisor(store, only=[slug], private=True)
    supervisor.bus.subscribe(watch)
    if interactive():
        from prehole.cli.ask import terminal_asker

        supervisor.tunnels.asker = terminal_asker
    try:
        await supervisor.start()
        proxy = supervisor.proxies.get(slug)
        if proxy is None or proxy.state is not ProxyState.RUNNING:
            raise CliError(f"{slug} did not start: {proxy.error if proxy else 'see prehole ls'}")
        if proxy.tunnel:  # so that the command's first request does not meet a question
            status = await proxy.tunnel.ready()
            if status.state.value != "open":
                complain(f"the tunnel to {status.host} is not up: {status.detail}")
        # the terminal is the command's now: what it types must not answer a tunnel
        supervisor.tunnels.stop_asking()
        variables = client_env(store, slug, proxy.profile, proxy.url)
        code = await _run(command, _environment(variables, proxy.profile, command[0], proxy.url))
    finally:
        await supervisor.close()
    if not quiet:
        note(f"prehole: {_summary(counts, verdicts)}")
    return code


def exec_(
    ctx: typer.Context,
    words: Annotated[
        list[str] | None, typer.Argument(metavar="NAME -- COMMAND...", help="What to run.")
    ] = None,
    show: Annotated[bool, typer.Option("--show", help="Print each request on stderr.")] = False,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="No summary.")] = False,
) -> None:
    """Run a command with a proxy up and its variables set."""
    words = list(words or [])
    after = ctx.meta.get("after")
    if after is None:
        name, command = (words[0] if words else None), words[1:]
    else:
        if len(words) > 1:
            raise UsageError("only the proxy's name goes before --")
        name, command = (words[0] if words else None), after
    if not command:
        raise UsageError("say what to run: prehole exec NAME -- COMMAND")
    store = open_store()
    raise typer.Exit(asyncio.run(_exec(store, pick(store, name), command, show, quiet)))

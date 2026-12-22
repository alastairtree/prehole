"""Reading the logs, and the local certificates."""

from __future__ import annotations

import asyncio
import json
import os
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer

from prehole import __version__, style
from prehole.cli.common import CliError, Json, Name, note, open_store, pick, print_json, table
from prehole.cli.printer import entry_line

if TYPE_CHECKING:
    from prehole.logs.access import AccessEntry
    from prehole.paths import Home

_REFUSED = ("denied", "unauthorized")


def _day(text: str | None) -> date | None:
    if text is None:
        return None
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise CliError(f"{text!r} is not a date like 2026-01-31") from None


def _write_har(
    home: Home, slug: str, day: date | None, limit: int | None, out: Path | None
) -> None:
    from prehole.logs.reader import days, har_entries

    if day is None:
        day = next(
            (d for d in days(home, slug) if (home.log_dir(slug) / f"{d}.har").is_file()), None
        )
    entries = har_entries(home, slug, day, limit) if day else []
    if not entries:
        raise CliError(f"no captured traffic: turn it on with prehole set {slug} logging.bodies=on")
    creator = {"name": "prehole", "version": __version__}
    text = json.dumps({"log": {"version": "1.2", "creator": creator, "entries": entries}})
    if out is None:
        print(text)
        return
    # bodies can be private: the file is the owner's from the start
    handle = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as file:
        file.write(text)
    plural = "entry" if len(entries) == 1 else "entries"
    print(f"Wrote {len(entries)} {plural} to {out}.")


async def _follow(entries: object, denied: bool) -> None:
    async for entry in entries:  # ty: ignore[not-iterable]
        if not denied or entry.verdict in _REFUSED:
            entry_line(entry)


def logs(
    name: Name = None,
    follow: Annotated[bool, typer.Option("--follow", "-f", help="Keep printing.")] = False,
    day: Annotated[str | None, typer.Option("--day", help="YYYY-MM-DD")] = None,
    number: Annotated[int | None, typer.Option("-n", min=0, help="How many (50).")] = None,
    har: Annotated[bool, typer.Option("--har", help="Full traffic as HAR.")] = False,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="For --har.")] = None,
    denied: Annotated[bool, typer.Option("--denied", help="Only what was refused.")] = False,
    path: Annotated[bool, typer.Option("--path", help="Print the log folder.")] = False,
) -> None:
    """Show the requests a proxy has seen."""
    from prehole.logs import reader

    store = open_store()
    slug = pick(store, name)
    home = store.home
    if path:
        print(home.log_dir(slug))
        return
    when = _day(day)
    if har:
        _write_har(home, slug, when, number, output)
        return
    if output:
        raise CliError("-o goes with --har")
    # taken before reading what is there, so nothing falls between the two
    later = reader.follow(home, slug) if follow else None
    limit = 50 if number is None else number
    entries: list[AccessEntry] = reader.access_entries(home, slug, when, None if denied else limit)
    if denied:
        entries = [e for e in entries if e.verdict in _REFUSED]
    entries = entries[-limit:] if limit else []
    for entry in entries:
        entry_line(entry)
    if later is not None:
        try:
            asyncio.run(_follow(later, denied))
        except KeyboardInterrupt:
            return
    elif not entries and limit:
        note("Nothing logged yet.")


certs = typer.Typer(help="Local certificates for --https.", rich_markup_mode=None)


@certs.callback(invoke_without_command=True)
def list_certificates(ctx: typer.Context, as_json: Json = False) -> None:
    """List the certificates, or make one with `certs new`."""
    if ctx.invoked_subcommand is not None:
        return
    from prehole.tls import list_certs

    found = list_certs(open_store().home)
    if as_json:
        print_json(
            [
                {
                    "name": c.name,
                    "cert": str(c.cert),
                    "key": str(c.key),
                    "expires": c.not_after,
                    "hosts": c.hosts,
                }
                for c in found
            ]
        )
    elif not found:
        note("No certificates yet. prehole certs new makes one.")
    else:
        table(
            [
                [
                    (c.name, style.AMBER),
                    f"until {c.not_after:%Y-%m-%d}",
                    ",".join(c.hosts),
                    str(c.cert),
                ]
                for c in found
            ]
        )


@certs.command("new")
def new_certificate(
    name: Annotated[str, typer.Argument()] = "prehole",
    host: Annotated[
        list[str] | None, typer.Option("--host", help="Name or address; repeatable.")
    ] = None,
) -> None:
    """Make a self-signed certificate that clients can trust."""
    from prehole.tls import generate_cert

    home = open_store().home
    info = generate_cert(home, name, host) if host else generate_cert(home, name)
    print(f"Certificate  {info.cert}")
    print(f"Key          {info.key}")
    note(f"Use it with: prehole set <name> listen.https=on listen.cert={info.name}")

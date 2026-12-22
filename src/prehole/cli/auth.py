"""Signing in and the values that stay private: login, logout, token, creds, secret."""

from __future__ import annotations

import asyncio
import contextlib
import getpass
import os
import sys
import threading
import time
from typing import TYPE_CHECKING, Annotated
from urllib.parse import urlsplit

import typer

from prehole import style
from prehole.cli.common import (
    CliError,
    Json,
    Name,
    UsageError,
    complain,
    interactive,
    note,
    open_store,
    pick,
    print_json,
    printable,
    split_name,
    table,
)

if TYPE_CHECKING:
    from prehole.auth.login import LoginFlow
    from prehole.profile import OAuth
    from prehole.secrets import Secrets, Token
    from prehole.store import Store


def _pasted_lines() -> asyncio.Queue[str]:
    """Lines typed on stdin, read without a lock that would hold up the exit."""
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[str] = asyncio.Queue()

    def read() -> None:
        pending = b""
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            fd = sys.stdin.fileno()
            while chunk := os.read(fd, 4096):
                *lines, pending = (pending + chunk).split(b"\n")
                for line in lines:
                    loop.call_soon_threadsafe(queue.put_nowait, line.decode("utf-8", "replace"))
            if pending:
                loop.call_soon_threadsafe(queue.put_nowait, pending.decode("utf-8", "replace"))

    threading.Thread(target=read, daemon=True).start()
    return queue


async def _wait_for_browser(flow: LoginFlow) -> Token:
    """Whichever comes first: the browser calling back, or its address pasted here."""
    from prehole.auth.discovery import AuthError

    lines = _pasted_lines()

    async def paste() -> None:
        while True:
            line = (await lines.get()).strip()
            if not line:
                continue
            try:
                await flow.submit(line)
            except AuthError as error:
                complain(error)
            else:
                return

    pasting = asyncio.create_task(paste())
    try:
        return await flow.wait()
    finally:
        pasting.cancel()


async def _login(store: Store, slug: str, no_browser: bool) -> Token:
    from prehole.auth.login import LoginFlow, login, save_login

    profile = store.load(slug)
    if profile.oauth and (hosts := _other_hosts(profile.oauth)):
        print(f"Note: tokens will come from {printable(', '.join(hosts))}", flush=True)
    if profile.oauth is None or profile.oauth.flow != "browser":
        return await login(slug, store)

    opener = (lambda url: False) if no_browser else None
    async with LoginFlow(slug, store, open_browser=opener) as flow:
        opened = "Your browser should be open. If not, visit" if flow.browser_opened else "Visit"
        print(f"{opened}:\n\n  {printable(flow.authorize_url)}\n", flush=True)
        note("Signed in elsewhere? Paste the address the browser ended on here.")
        token = await _wait_for_browser(flow)

    await save_login(slug, store, token)
    return token


def _other_hosts(oauth: OAuth) -> list[str]:
    """Hosts a profile names for sign-in that are not its issuer's."""
    if not oauth.issuer:
        return []
    named = (urlsplit(u).netloc for u in (oauth.authorize_url, oauth.token_url) if u)
    return sorted(set(named) - {urlsplit(oauth.issuer).netloc})


def login(
    name: Name = None,
    no_browser: Annotated[
        bool, typer.Option("--no-browser", help="Only print the address.")
    ] = False,
) -> None:
    """Sign in to a proxy's backend."""
    store = open_store()
    slug = pick(store, name)
    if store.load(slug).oauth is None:
        raise CliError(f"{slug} has no sign-in: it needs no prehole login")
    asyncio.run(_login(store, slug, no_browser))
    print(f"Signed in to {slug}.")


def logout(name: Name = None) -> None:
    """Forget a proxy's token, and revoke it if the provider can."""
    from prehole.auth.oauth import logout as sign_out

    store = open_store()
    slug = pick(store, name)
    had = store.secrets(slug).token is not None
    revoked = asyncio.run(sign_out(slug, store))
    if not had:
        print(f"{slug} was not signed in.")
    else:
        extra = " and the provider revoked the token" if revoked else ""
        print(f"Signed out of {slug}{extra}.")


def token(
    name: Name = None,
    reveal: Annotated[bool, typer.Option("--reveal", help="Print the access token.")] = False,
    as_json: Json = False,
) -> None:
    """The state of a proxy's token."""
    from prehole.cli.inspect import token_status

    store = open_store()
    slug = pick(store, name)
    profile = store.load(slug)
    if profile.oauth is None:
        raise CliError(f"{slug} has no sign-in, so there is no token")
    held = store.secrets(slug).token
    if reveal:
        if held is None:
            raise CliError(f"not signed in: prehole login {slug}")
        note("prehole: this is the real credential. Mind where it ends up.")
        print(held.access_token)
        return
    status = token_status(store, slug, profile)
    if as_json:
        print_json({"slug": slug, **status})
        return
    now = time.time()
    rows = [("state", status["state"])]
    if status["detail"]:
        rows.append(("detail", status["detail"]))
    if status.get("user"):
        rows.append(("user", status["user"]))
    if status.get("obtained_at"):
        rows.append(("age", style.human_age(now - status["obtained_at"])))
    for label, key in (("expires", "expires_at"), ("sign-in ends", "refresh_expires_at")):
        if when := status.get(key):
            rows.append(
                (label, f"in {style.human_age(when - now)}" if when > now else "already past")
            )
    table([[(k, style.MUTED), printable(v)] for k, v in rows])


def creds(
    name: Name = None,
    rotate: Annotated[bool, typer.Option("--rotate", help="Make new ones.")] = False,
    user: Annotated[str | None, typer.Option("--user", help="Set the username.")] = None,
    password_stdin: Annotated[
        bool, typer.Option("--password-stdin", help="Read the new password or key from stdin.")
    ] = False,
    as_json: Json = False,
) -> None:
    """The local credentials a client presents to a proxy."""
    from prehole.secrets import Secrets

    store = open_store()
    slug = pick(store, name)
    auth = store.load(slug).local_auth
    password = sys.stdin.read().rstrip("\r\n") if password_stdin else ""
    if password_stdin and not password:
        raise CliError("nothing came in on stdin")
    if user is not None and (not user or ":" in user or not user.isprintable()):
        raise UsageError("a username cannot be empty or hold ':' or control characters")

    def change(secrets: Secrets) -> None:
        if rotate:
            fresh = Secrets.generate()
            secrets.local_password, secrets.local_key = fresh.local_password, fresh.local_key
        if user is not None:
            secrets.local_user = user
        if password:
            if auth.mode == "header":
                secrets.local_key = password
            else:
                secrets.local_password = password

    changing = rotate or user is not None or password_stdin
    secrets = store.update_secrets(slug, change) if changing else store.secrets(slug)
    if auth.mode == "none":
        note(f"{slug} asks for no credentials.")
        return
    if auth.mode == "header":
        values = {"header": auth.header, "key": secrets.local_key}
    else:
        values = {"user": secrets.local_user, "password": secrets.local_password}
    if as_json:
        print_json(values)
    else:
        table([[(k, style.MUTED), v] for k, v in values.items()])


def secret(
    args: Annotated[list[str], typer.Argument(metavar="NAME KEY", help="KEY of {secret:KEY}.")],
    stdin: Annotated[bool, typer.Option("--stdin", help="Read the value from stdin.")] = False,
    unset: Annotated[bool, typer.Option("--unset", help="Forget it.")] = False,
) -> None:
    """Set a private value: a {secret:KEY} of the profile, or client_secret."""
    from prehole.store import placeholders

    ref, (key,) = split_name(args, 1)
    store = open_store()
    slug = pick(store, ref)
    profile = store.load(slug)
    value = ""
    if not unset:
        if stdin:
            value = sys.stdin.read().rstrip("\r\n")
        elif interactive():
            value = getpass.getpass(f"{key}: ")
        else:
            raise UsageError("give the value on stdin with --stdin")
        if not value:
            raise CliError("no value given, nothing changed")
        if key == "basic" and ":" in value:  # "user:password", as the header wants it
            value = encode_basic(value)

    def change(secrets: Secrets) -> None:
        if key == "client_secret":
            secrets.client_secret = value
        elif unset:
            secrets.values.pop(key, None)
        else:
            secrets.values[key] = value

    store.update_secrets(slug, change)
    print(f"{'Forgot' if unset else 'Saved'} {key} for {slug}.")
    wanted = {n for kind, n in placeholders(profile) if kind == "secret"}
    if key != "client_secret" and key not in wanted and not unset:
        note(f"Note: nothing in {slug} uses {{secret:{key}}} yet.")


def encode_basic(pair: str) -> str:
    import base64

    return base64.b64encode(pair.encode()).decode()

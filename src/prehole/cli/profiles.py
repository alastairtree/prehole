"""Managing profiles: enable, disable, rm, cp, rename, export, share, import."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer

from prehole import style
from prehole.cli.common import (
    CliError,
    Name,
    UsageError,
    Yes,
    complain,
    emit,
    interactive,
    literal_credentials,
    note,
    open_store,
    pick,
    printable,
    running,
    split_name,
    styled,
    table,
)

if TYPE_CHECKING:
    from prehole.profile import Profile
    from prehole.store import Store


def _set_enabled(name: str | None, enabled: bool) -> None:
    store = open_store()
    slug = pick(store, name)

    def change(profile: Profile) -> Profile:
        profile.enabled = enabled
        return profile

    store.update(slug, change)
    print(f"{'Enabled' if enabled else 'Disabled'} {slug}.")


def enable(name: Name = None) -> None:
    """Let a proxy run."""
    _set_enabled(name, True)


def disable(name: Name = None) -> None:
    """Keep a proxy, but do not run it."""
    _set_enabled(name, False)


def rm(
    name: Name = None,
    yes: Yes = False,
    logs: Annotated[bool, typer.Option("--logs", help="Delete its logs too.")] = False,
) -> None:
    """Delete a proxy and its secrets."""
    store = open_store()
    slug = pick(store, name)
    if not yes:
        if not interactive():
            raise UsageError("add -y to delete without being asked")
        busy = " It is running." if running(store.home, slug) else ""
        if not typer.confirm(f"Delete {slug} and its secrets?{busy}", default=False):
            raise typer.Abort
    store.delete(slug, logs=logs)
    print(f"Removed {slug}. The hole is filled in.")


def cp(
    args: Annotated[list[str] | None, typer.Argument(metavar="NAME [NEW]")] = None,
) -> None:
    """Copy a proxy, with a port and local credentials of its own."""
    args = list(args or [])
    if len(args) > 2:
        raise UsageError("cp takes a name and, if you like, a new name")
    store = open_store()
    slug = pick(store, args[0] if args else None)
    new = store.duplicate(slug, args[1] if len(args) > 1 else None)
    print(f"Copied {slug} to {new}.")


def rename(
    args: Annotated[list[str], typer.Argument(metavar="NAME NEW")],
) -> None:
    """Change a proxy's friendly name; the slug and files stay."""
    ref, (new,) = split_name(args, 1)
    store = open_store()
    slug = pick(store, ref)
    store.rename(slug, new)
    print(f"{slug} is now called {printable(new.strip())}.")


def _warn_literals(store: Store, slug: str) -> None:
    if names := literal_credentials(store.load(slug)):
        complain(
            f"warning: {', '.join(names)} holds a value written into the profile, "
            "so it goes along. Use {secret:NAME} instead."
        )


def export(
    name: Name = None,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="A file.")] = None,
) -> None:
    """Print a proxy as a file to give someone. No secrets in it."""
    store = open_store()
    slug = pick(store, name)
    text = store.export_text(slug)
    _warn_literals(store, slug)
    if output is None:
        sys.stdout.write(text)
        return
    output.write_text(text, encoding="utf-8")
    print(f"Wrote {output}.")


def share(name: Name = None) -> None:
    """A link that holds a proxy's settings, for a friend."""
    store = open_store()
    slug = pick(store, name)
    link = store.share_link(slug)
    _warn_literals(store, slug)
    print(link)
    note(
        f"\nThe file is {store.home.profile_file(slug)}.\n"
        "Your friend runs: prehole import '<the link>'\n"
        "then adds their own keys, or signs in with prehole login. None of yours are in it."
    )


def _read_source(source: str) -> str:
    from prehole.store import MAX_IMPORT_BYTES, SHARE_PREFIX

    if source == "-":
        return sys.stdin.read(MAX_IMPORT_BYTES + 1)
    if source.startswith(SHARE_PREFIX):
        return source
    path = Path(source).expanduser()
    if not path.is_file():
        raise CliError(f"{source} is not a file or a prehole: link")
    if path.stat().st_size > MAX_IMPORT_BYTES:
        raise CliError(f"{source} is too big to be a prehole profile")
    try:
        return path.read_text(encoding="utf-8-sig")
    except UnicodeError:
        raise CliError(f"{source} is not a text file") from None


def _summary(profile: Profile) -> None:
    from prehole.cli.common import shown_headers
    from prehole.cli.inspect import auth_kind
    from prehole.store import import_warnings

    policy = profile.policy
    rows = [("name", profile.name), ("backend", profile.url), ("sign-in", auth_kind(profile))]
    rows += [("header", f"{k}: {v}") for k, v in shown_headers(profile.headers.set).items()]
    rows += [("read-only", "yes" if policy.read_only else "no")]
    rows += [("deny", r) for r in policy.deny] + [("allow", r) for r in policy.allow]
    rows += [("read-only lets", r) for r in policy.read_only_allow]
    table([[(k, style.MUTED), printable(v)] for k, v in rows])
    for warning in import_warnings(profile):
        emit(styled(("! ", style.GOLD), (printable(warning), style.GOLD)))


def import_(
    source: Annotated[str, typer.Argument(metavar="FILE|LINK|-")],
    yes: Yes = False,
) -> None:
    """Add a proxy someone shared."""
    from prehole.secrets import Secrets
    from prehole.store import missing_secrets

    store = open_store()
    profile = store.parse_import(_read_source(source))
    _summary(profile)
    ask = interactive() and source != "-"
    if not yes:
        if not ask:
            raise UsageError("add -y to import without being asked")
        if not typer.confirm("Add it?", default=False):
            raise typer.Abort
    used = {p.listen.port for p in store.load_all()[0].values()}
    if profile.listen.port in used:
        profile.listen.port = 0
    secrets = Secrets.generate()
    if ask and not yes:
        for key in missing_secrets(profile, secrets):
            prompt = f"{key} (hidden, Enter to skip)"
            if value := typer.prompt(prompt, hide_input=True, default="", show_default=False):
                secrets.values[key] = value
    slug = store.create(profile, secrets)
    emit(styled("Added ", (slug, style.AMBER)))
    saved = store.load(slug)
    for key in missing_secrets(saved, store.secrets(slug)):
        emit(f"Next: prehole secret {slug} {key}")
    if saved.oauth and saved.oauth.flow == "client_credentials":
        emit(f"Next: prehole secret {slug} client_secret")
    elif saved.oauth:
        emit(f"Next: prehole login {slug}")

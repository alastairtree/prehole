"""What every command needs: the store, the profile it is about, output and errors."""

from __future__ import annotations

import json
import re
import sys
from typing import TYPE_CHECKING, Annotated, Any, NoReturn, cast

import typer
from typer.core import TyperGroup

from prehole.cli import interactive as interactive

if TYPE_CHECKING:
    from rich.text import Text

    from prehole.paths import Home
    from prehole.profile import Profile
    from prehole.store import Store

# NAME may be left out when there is only one profile
Name = Annotated[str | None, typer.Argument(help="Slug, name or the start of either.")]
Json = Annotated[bool, typer.Option("--json", help="Print JSON.")]
Yes = Annotated[bool, typer.Option("--yes", "-y", help="Do not ask.")]

SENSITIVE = re.compile(r"authorization|cookie|key|token|secret|passw|credential", re.IGNORECASE)
MASK = "••••"


def _click_error(name: str) -> type[Exception]:
    """A class of the Click that Typer carries, which it does not export."""
    return cast(
        "type[Exception]", next(c for c in typer.BadParameter.__mro__ if c.__name__ == name)
    )


_USAGE = _click_error("UsageError")
_CLICK = _click_error("ClickException")


class UsageError(Exception):
    """The command line does not make sense: exit code 2."""


class CliError(Exception):
    """Anything else that stops a command, said in one sentence."""


def _message(error: Exception) -> str:
    return getattr(error, "format_message", lambda: str(error))()


def printable(text: object) -> str:
    """Text from a file or a client, made safe to put on a terminal."""
    return "".join(c if c.isprintable() else "�" for c in str(text))


def complain(message: object) -> None:
    line = " ".join(str(message).split())
    print(f"prehole: {printable(line)}", file=sys.stderr, flush=True)


def note(message: str) -> None:
    """Something for the person rather than for a pipe."""
    print(message, file=sys.stderr, flush=True)


def expected() -> tuple[type[BaseException], ...]:
    from prehole.auth.base import SignInRequired
    from prehole.auth.discovery import AuthError
    from prehole.store import StoreError
    from prehole.tls import TlsError
    from prehole.tunnel import TunnelError

    return (CliError, StoreError, AuthError, SignInRequired, TlsError, TunnelError, OSError)


class Group(TyperGroup):
    """Turns every expected failure into one line on stderr and an exit code."""

    def main(self, *args: Any, **kwargs: Any) -> NoReturn:
        kwargs["standalone_mode"] = False
        try:
            code = super().main(*args, **kwargs)
        except _USAGE as error:
            complain(f"{_message(error)} (try --help)")
            sys.exit(2)
        except _CLICK as error:
            complain(_message(error))
            sys.exit(1)
        except UsageError as error:
            complain(error)
            sys.exit(2)
        except (typer.Abort, KeyboardInterrupt, EOFError):
            note("")
            complain("stopped, nothing more done")
            sys.exit(130)
        except BrokenPipeError:
            sys.exit(1)
        except Exception as error:
            if not isinstance(error, expected()):
                raise
            complain(error)
            sys.exit(1)
        sys.exit(code if isinstance(code, int) else 0)


def open_store() -> Store:
    from prehole.store import Store

    return Store()


def pick(store: Store, ref: str | None) -> str:
    """The slug the person means; the only one there is when they did not say."""
    if ref:
        return store.resolve(ref)
    slugs = store.slugs()
    if len(slugs) == 1:
        return slugs[0]
    if not slugs:
        raise CliError("there are no proxies yet: prehole add <url>")
    raise UsageError(f"say which one: {', '.join(slugs)}")


def split_name(args: list[str], names: int) -> tuple[str | None, list[str]]:
    """Take NAME off the front of `args` when there is one more than the `names` that follow it."""
    if len(args) == names:
        return None, args
    if len(args) == names + 1:
        return args[0], args[1:]
    raise UsageError("wrong number of arguments")


def emit(text: Text | str = "", *, err: bool = False) -> None:
    """Print one line: coloured on a terminal, plain and unwrapped in a pipe."""
    from rich.console import Console

    console = Console(stderr=err, highlight=False, markup=False, emoji=False)
    console.print(text, soft_wrap=True)


def styled(*parts: str | tuple[str, str]) -> Text:
    from rich.text import Text

    return Text.assemble(*(p if isinstance(p, str) else (p[0], p[1]) for p in parts))


def table(rows: list[list[str | tuple[str, str]]], headings: list[str] | None = None) -> None:
    """Aligned columns, two spaces apart."""
    from rich.cells import cell_len

    from prehole import style

    if headings:
        rows = [[(h, style.MUTED) for h in headings], *rows]
    cells = [[(c, "") if isinstance(c, str) else c for c in row] for row in rows]
    widths = [max(cell_len(row[i][0]) for row in cells) for i in range(len(cells[0]))]
    for row in cells:
        parts: list[str | tuple[str, str]] = []
        for i, (text, colour) in enumerate(row):
            parts.append((text, colour))
            if i < len(row) - 1:
                parts.append(" " * (widths[i] - cell_len(text) + 2))
        line = styled(*parts)
        line.rstrip()
        emit(line)


def print_json(value: object) -> None:
    print(json.dumps(value, indent=2, default=str), flush=True)


def local_url(profile: Profile) -> str:
    """Where a profile listens when it runs; empty when the port is picked at start."""
    if not profile.listen.port:
        return ""
    scheme = "https" if profile.listen.https else "http"
    return f"{scheme}://127.0.0.1:{profile.listen.port}"


def running(home: Home, slug: str) -> tuple[int, str] | None:
    """The pid and URL of another prehole that is serving this profile right now."""
    import socket
    from urllib.parse import urlsplit

    from prehole.engine.listen import other_owner, read_run_file

    data = read_run_file(home, slug) or {}
    url = str(data.get("url", ""))
    try:
        port = urlsplit(url).port
    except ValueError:
        return None
    if not port or not (pid := other_owner(home, slug, port)):
        return None
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return pid, url
    except OSError:
        return None


def via_host(via: str) -> str:
    """The far machine's name, for a short mention."""
    from prehole.via import parse_via

    return parse_via(via).host


def shown_headers(headers: dict[str, str]) -> dict[str, str]:
    """Header templates, with anything that looks like a pasted-in credential blanked."""
    return {
        name: MASK if SENSITIVE.search(name) and "{" not in value else value
        for name, value in headers.items()
    }


def literal_credentials(profile: Profile) -> list[str]:
    """Headers whose value is a credential written into the shareable profile."""
    shown = shown_headers(profile.headers.set)
    return [name for name, value in shown.items() if value == MASK]

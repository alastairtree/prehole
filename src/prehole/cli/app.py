"""The Typer app: what bare `prehole` does, and every command hung on it."""

from __future__ import annotations

import sys
from typing import Annotated

import typer

from prehole import __version__
from prehole.cli import add, auth, config, execute, inspect, logs, profiles, rules, serve
from prehole.cli.common import Group, interactive, note

app = typer.Typer(
    cls=Group,
    help="Local API proxies that handle the hard auth, show every call and keep tools on a leash.",
    rich_markup_mode=None,
    pretty_exceptions_enable=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)


def _version(value: bool) -> None:
    if value:
        print(f"prehole {__version__}")
        raise typer.Exit


@app.callback(invoke_without_command=True)
def root(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version, is_eager=True, help="Print the version."),
    ] = False,
) -> None:
    """Run without a command for the terminal UI."""
    if ctx.invoked_subcommand is not None:
        return
    if interactive():
        try:
            from prehole.tui import run  # ty: ignore[import-not-found]
        except ImportError:
            pass
        else:
            run()
            return
    inspect.ls()
    sys.stdout.flush()
    note("\nprehole --help lists the commands.")


app.command("add")(add.add)
app.command("ls")(inspect.ls)
app.command("list", hidden=True)(inspect.ls)
app.command("show")(inspect.show)
app.command("status")(inspect.status)
app.command("path")(inspect.path)
app.command("recipes")(inspect.recipes)

app.command("up")(serve.up)
app.command("exec", cls=execute.ExecCommand)(execute.exec_)
app.command("env")(serve.env)

app.command("login")(auth.login)
app.command("logout")(auth.logout)
app.command("token")(auth.token)
app.command("creds")(auth.creds)
app.command("secret")(auth.secret)

app.command("enable")(profiles.enable)
app.command("disable")(profiles.disable)
app.command("rm")(profiles.rm)
app.command("cp")(profiles.cp)
app.command("rename")(profiles.rename)
app.command("export")(profiles.export)
app.command("share")(profiles.share)
app.command("import")(profiles.import_)

app.command("allow")(rules.allow)
app.command("deny")(rules.deny)
app.command("read-only")(rules.read_only)
app.command("test")(rules.test)
app.command("rules")(rules.rules)

app.command("set")(config.set_)
app.command("get")(config.get)
app.command("edit")(config.edit)

app.command("logs")(logs.logs)
app.add_typer(logs.certs, name="certs")

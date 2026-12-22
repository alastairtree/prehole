"""How to point a tool at a proxy."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, ClassVar, cast

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import VerticalScroll
from textual.widget import Widget
from textual.widgets import Static

from prehole import shell, style
from prehole.secrets import Secrets
from prehole.store import StoreError
from prehole.tui.dialogs import Confirm
from prehole.tui.traffic import clean

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp
    from prehole.tui.base import Keys

_LINE = re.compile(r"(export |set -gx |\$env:)(\w+)(=| = | )(.*)", re.S)
HIDDEN = "••••••••"


class ConnectTab(VerticalScroll, can_focus=True):
    """The variables, a ready command, and the local credentials."""

    DEFAULT_CSS = f"""
    ConnectTab {{ padding: 0 1; scrollbar-size-vertical: 1; }}
    ConnectTab .box {{
        border: round {style.RIM}; border-title-color: {style.MUTED};
        padding: 0 1; height: auto; margin-bottom: 1;
    }}
    ConnectTab:focus .box {{ border: round {style.RIM}; }}
    ConnectTab:focus #env {{ border: round {style.AMBER}; }}
    ConnectTab:focus {{ background-tint: 0%; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("c", "copy", "copy the variables"),
        Binding("e", "copy_exec", "copy the command"),
        Binding("v", "reveal", "show or hide the password"),
        Binding("g", "new_credentials", "new local credentials"),
    ]
    KEYS: ClassVar[Keys] = [
        ("c", "copy env"),
        ("e", "copy command"),
        ("v", "reveal"),
        ("g", "new password"),
        ("escape", "up"),
    ]

    def __init__(self, slug: str) -> None:
        super().__init__()
        self.slug = slug
        self.revealed = False

    @property
    def prehole(self) -> PreholeApp:
        return cast("PreholeApp", self.app)

    def primary(self) -> Widget:
        return self

    def compose(self) -> ComposeResult:
        for name, title in (("env", "environment"), ("run", "or run one command with them set")):
            box = Static(id=name, classes="box")
            box.border_title = f" {title} "
            yield box
        yield Static(id="who")

    def on_mount(self) -> None:
        self.refresh_view()

    def _command(self) -> str:
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        mode = proxy.profile.local_auth.mode if proxy else "none"
        here = shell.current()
        user, password, key, url = (
            shell.variable(f"PREHOLE_{name}", here) for name in ("USER", "PASSWORD", "KEY", "URL")
        )
        header = proxy.profile.local_auth.header if proxy else ""
        if here is shell.Shell.powershell:  # without double quotes, which it loses on the way
            auth = {"basic": f"-u {user}:{password} ", "header": f"-H ('{header}: ' + {key}) "}
            inner = f"curl.exe {auth.get(mode, '')}{url}/"
        else:
            auth = {"basic": f'-u "{user}:{password}" ', "header": f'-H "{header}: {key}" '}
            inner = f'curl {auth.get(mode, "")}"{url}/"'
        return f"prehole exec {self.slug} -- {shell.run_in(inner, here)}"

    def refresh_view(self) -> None:
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy is None or not self.query("#who"):
            return
        env = proxy.client_env()
        secret = {proxy.secrets.local_password, proxy.secrets.local_key} - {""}
        out = Text()
        for line in shell.assignments(env, shell.current()):
            match = _LINE.match(line)
            assert match is not None  # noqa: S101
            before, name, between, value = match.groups()
            if not self.revealed:
                for word in secret:
                    value = value.replace(word, HIDDEN)
            out.append(before, style.MUTED).append(name, style.TEAL)
            out.append(between, style.MUTED).append(value + "\n", style.TEXT)
        out.rstrip()
        self.query_one("#env", Static).update(out)
        prompt = "> " if shell.current() is shell.Shell.powershell else "$ "
        self.query_one("#run", Static).update(Text.assemble((prompt, style.MUTED), self._command()))
        mode = proxy.profile.local_auth.mode
        who = Text()
        if mode == "none":
            who.append("No local credentials: ", style.GOLD)
            who.append("anything on this machine can use this proxy.", style.MUTED)
        else:
            what = "a username and password" if mode == "basic" else "a key in a header"
            who.append(f"Tools sign in here with {what}. ", style.MUTED)
            who.append("The backend's real credential never leaves prehole.", style.MUTED)
        if proxy.profile.listen.external:
            who.append("\nOther machines can reach this proxy.", style.GOLD)
        self.query_one("#who", Static).update(who)

    def action_copy(self) -> None:
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy:
            lines = shell.assignments(proxy.client_env(), shell.current())
            self.prehole.copy("\n".join(lines) + "\n", "connection settings")

    def action_copy_exec(self) -> None:
        self.prehole.copy(self._command(), "command")

    def action_reveal(self) -> None:
        self.revealed = not self.revealed
        self.refresh_view()

    def action_new_credentials(self) -> None:
        async def answer(yes: bool | None) -> None:
            if not yes:
                return
            fresh = Secrets.generate()

            def change(secrets: Secrets) -> None:
                secrets.local_user = fresh.local_user
                secrets.local_password = fresh.local_password
                secrets.local_key = fresh.local_key

            store = self.prehole.store
            try:
                store.load(self.slug)
                with store.secrets_lock(self.slug):
                    store.load(self.slug)  # still there, now that it cannot be removed
                    store.update_secrets(self.slug, change)
            except (StoreError, OSError) as error:
                self.notify(clean(str(error)), markup=False, severity="error")
                return
            await self.prehole.supervisor.refresh()
            self.refresh_view()
            self.notify("new local credentials", timeout=2)

        self.app.push_screen(
            Confirm(
                "new local credentials",
                "Tools using the old username, password or key will be refused from now on.",
                "replace them",
            ),
            answer,
        )

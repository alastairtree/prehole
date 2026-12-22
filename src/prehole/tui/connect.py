"""How to point a tool at a proxy."""

from __future__ import annotations

import os
import re
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, cast

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, VerticalScroll
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Static

from prehole import DOCS_URL, shell, style
from prehole.recipes import RECIPES, Recipe, missing_reads, needed_sign_in
from prehole.secrets import Secrets
from prehole.shell import Shell
from prehole.store import StoreError
from prehole.tls import AUTO_NAME, list_certs
from prehole.tui import prefs
from prehole.tui.dialogs import Confirm
from prehole.tui.settings import DocsLink
from prehole.tui.traffic import clean

if TYPE_CHECKING:
    from prehole.engine.server import ProxyServer
    from prehole.tui.app import PreholeApp
    from prehole.tui.base import Keys

_LINE = re.compile(r"(export |set -gx |\$env:)?(\w+)(=| = | )(.*)", re.S)
HIDDEN = "••••••••"
_MARK = "PREHOLEHIDDEN"  # stands in for a secret while quoting, so quoting does not change
SHELL_NAMES = {
    Shell.powershell: "PowerShell",
    Shell.bash: "bash / zsh",
    Shell.fish: "fish",
    Shell.dotenv: ".env",
}
_WSL_GUIDE = DOCS_URL + "guides/wsl-and-containers/#wsl-with-a-nat-network"
_MODES = {"basic": "username and password", "header": "a key in a header"}
_NO_PORT = "open it first: it picks its port when it opens"


def recipe_with_tool(proxy: ProxyServer) -> Recipe | None:
    recipe = RECIPES.get(proxy.profile.recipe)
    return recipe if recipe and recipe.tool else None


def variables(proxy: ProxyServer, *, curl: bool = False) -> dict[str, str]:
    """One view's variables: the tool's, or the general ones and the profile's own."""
    parts = proxy.client_vars()
    if recipe_with_tool(proxy) is None:
        return parts.shell  # the general ones, and any the profile adds itself
    if not curl and needed_sign_in(proxy.profile) is None:
        return parts.tool
    own = {n: v for n, v in parts.tool.items() if n in proxy.profile.client.env}
    return {**own, **parts.general}


def own_certificate(proxy: ProxyServer) -> str:
    """The file a client must trust because prehole made the certificate itself, or ""."""
    listen = proxy.profile.listen
    if not listen.https:
        return ""
    if listen.cert == "auto":
        return str(Path(proxy.home.certs / f"{AUTO_NAME}.pem").absolute())
    # a certificate someone else signed is trusted, or not, as the system says
    return next(
        (
            str(info.cert.absolute())
            for info in list_certs(proxy.home)
            if info.name == listen.cert and info.self_signed
        ),
        "",
    )


class Choice(Static):
    """One of a row of options, the chosen one in brackets."""

    DEFAULT_CSS = f"""
    Choice {{ width: auto; height: 1; margin-right: 1; color: {style.MUTED}; }}
    Choice:hover {{ background: {style.RIM}; color: {style.TEXT}; }}
    Choice.-chosen {{ color: {style.AMBER}; text-style: bold; }}
    """

    class Chosen(Message):
        def __init__(self, group: str, value: str) -> None:
            super().__init__()
            self.group, self.value = group, value

    def __init__(self, group: str, value: str, label: str) -> None:
        super().__init__(classes=group, markup=False)
        self.group, self.value, self.label = group, value, label

    def choose(self, chosen: bool, label: str = "") -> None:
        self.label = label or self.label
        self.set_class(chosen, "-chosen")
        self.update(f"[{self.label}]" if chosen else f" {self.label} ")

    def on_click(self) -> None:
        self.post_message(self.Chosen(self.group, self.value))


class Snippet(Static):
    """A box of text to paste: a click copies it."""

    class Clicked(Message):
        def __init__(self, what: str) -> None:
            super().__init__()
            self.what = what

    def __init__(self, what: str, key: str) -> None:
        super().__init__(id=what, classes="box", markup=False)
        self.what = what
        self.border_subtitle = f" {key} or click copies "
        self.copies = ""  # what goes to the clipboard: the real values

    def on_click(self, event: events.Click) -> None:
        self.post_message(self.Clicked(self.what))


class ToSettings(Static):
    class Clicked(Message):
        pass

    def on_click(self) -> None:
        self.post_message(self.Clicked())


class ConnectTab(VerticalScroll, can_focus=True):
    """The variables, ready commands, and the local credentials."""

    DEFAULT_CSS = f"""
    ConnectTab {{ padding: 0 1; scrollbar-size-vertical: 1; }}
    ConnectTab #choosers {{ height: auto; margin-bottom: 1; layout: horizontal; }}
    ConnectTab.-short #choosers {{ margin-bottom: 0; }}
    ConnectTab .chooser {{ width: auto; height: 1; }}
    ConnectTab .chooser-name {{ width: auto; margin-right: 1; color: {style.MUTED}; }}
    ConnectTab #view-chooser {{ margin-right: 3; }}
    ConnectTab .box {{
        border: round {style.RIM}; border-title-color: {style.MUTED};
        border-subtitle-color: {style.MUTED}; padding: 0 1; height: auto;
    }}
    ConnectTab .box:hover {{ background: {style.PANEL}; border: round {style.MUTED}; }}
    ConnectTab:focus #vars {{ border: round {style.AMBER}; }}
    ConnectTab:focus {{ background-tint: 0%; }}
    ConnectTab #who {{ margin-top: 1; }}
    ConnectTab.-short #who {{ margin-top: 0; }}
    ConnectTab #notice {{ color: {style.GOLD}; margin-bottom: 1; }}
    ConnectTab.-short #notice {{ margin-bottom: 0; }}
    ConnectTab.-narrow #choosers {{ layout: vertical; }}
    ConnectTab #wsl {{ width: auto; color: {style.MUTED}; padding: 0 2; }}
    ConnectTab #wsl:hover {{ color: {style.AMBER}; }}
    ConnectTab #to-settings {{ width: auto; }}
    ConnectTab #to-settings:hover {{ background: {style.RIM}; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("c", "copy('vars')", "copy the variables"),
        Binding("s", "copy('set')", "copy the line that sets them all"),
        Binding("r", "copy('run')", "copy the command to run"),
        Binding("e", "copy('exec')", "copy the one-go command"),
        Binding("t", "view", "show the tool or curl"),
        Binding("o", "shell", "show for the next shell"),
        Binding("v", "reveal", "show or hide the password"),
        Binding("g", "new_credentials", "new local credentials"),
    ]
    TOOL_KEYS: ClassVar[Keys] = [
        ("c", "copy"),
        ("r", "command"),
        ("t", "view"),
        ("o", "shell"),
        ("v", "reveal"),
        ("escape", "up"),
    ]
    PLAIN_KEYS: ClassVar[Keys] = [key for key in TOOL_KEYS if key[0] != "t"]

    def __init__(self, slug: str) -> None:
        super().__init__()
        self.slug = slug
        self.revealed = False
        self.KEYS: Keys = self.PLAIN_KEYS
        self.curl = False  # show plain curl although there is a tool
        self.system = os.name  # where this prehole runs, which the lines depend on

    @property
    def prehole(self) -> PreholeApp:
        return cast("PreholeApp", self.app)

    def primary(self) -> Widget:
        return self

    def compose(self) -> ComposeResult:
        yield Static(id="notice", markup=False)
        with Horizontal(id="choosers"):
            with Horizontal(id="view-chooser", classes="chooser"):
                yield Static("show", classes="chooser-name")
                yield Choice("view", "tool", "tool")
                yield Choice("view", "curl", "curl")
            with Horizontal(classes="chooser"):
                yield Static("for", classes="chooser-name")
                for kind, label in SHELL_NAMES.items():
                    yield Choice("shell", kind.value, label)
        yield Snippet("vars", "c")
        yield DocsLink(
            "", "in WSL's default network 127.0.0.1 is not Windows: see the guide ↗", id="wsl"
        )
        for what, key in (("set", "s"), ("run", "r"), ("exec", "e")):
            yield Snippet(what, key)
        yield Static(id="who", markup=False)
        yield ToSettings("Change the local prehole security in settings (5).", id="to-settings")

    def on_mount(self) -> None:
        self.refresh_view()

    def on_resize(self, event: events.Resize) -> None:
        self.set_class(self.app.size.height < 30, "-short")
        self.set_class(event.size.width < 76, "-narrow")  # the choosers no longer fit on a line

    def refresh_view(self) -> None:
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy is None or not self.query("#to-settings"):
            return
        recipe = recipe_with_tool(proxy)
        # the tool's lines cannot work behind another local sign-in, so curl's are shown
        needed = needed_sign_in(proxy.profile) if recipe else None
        chosen = recipe is not None and needed is None
        self.KEYS = self.TOOL_KEYS if chosen else self.PLAIN_KEYS
        curl = self.curl or not chosen
        kind = prefs.shell_of(self.prehole.store.home)
        self.query_one("#view-chooser").display = chosen
        self._show_notice(proxy, recipe, needed)
        for choice in self.query(Choice):
            if choice.group == "shell":
                choice.choose(choice.value == kind)
            elif recipe is not None:
                name = recipe.tool if choice.value == "tool" else ""
                choice.choose((choice.value == "curl") == curl, name)
        self._show_variables(proxy, recipe, curl, kind)
        self._show_commands(proxy, recipe, curl, kind)
        self.query_one("#wsl").display = shell.beside_windows(kind, self.system)
        self._show_who(proxy)

    def _show_notice(
        self, proxy: ProxyServer, recipe: Recipe | None, needed: tuple[str, str] | None
    ) -> None:
        lines = []
        if recipe and needed:
            mode, header = needed
            what = f"“{_MODES[mode]}”"
            if mode == proxy.profile.local_auth.mode:
                what = f"the key header “{header}”"
            lines.append(f"{recipe.tool} needs {what}: set it in settings (5). This is curl.")
        if not proxy.port:
            lines.append(f"{_NO_PORT}.")
        notice = self.query_one("#notice", Static)
        notice.display = bool(lines)
        notice.update("\n".join(lines))

    def _show_variables(
        self, proxy: ProxyServer, recipe: Recipe | None, curl: bool, kind: Shell
    ) -> None:
        env = variables(proxy, curl=curl)
        secrets = {proxy.secrets.local_password, proxy.secrets.local_key} - {""}
        shown = dict(env)
        if not self.revealed:
            for name, value in shown.items():
                for secret in secrets:
                    value = value.replace(secret, _MARK)
                shown[name] = value
        out = Text()
        for line in shell.assignments(shown, kind):
            line = line.replace(_MARK, HIDDEN)
            if match := _LINE.match(line):
                before, name, between, value = match.groups("")
                out.append(before, style.MUTED).append(name, style.TEAL)
                out.append(between, style.MUTED).append(value + "\n", style.TEXT)
        out.rstrip()
        box = self.query_one("#vars", Snippet)
        box.update(out)
        box.copies = "".join(line + "\n" for line in shell.assignments(env, kind))
        own = any(name in proxy.profile.client.env for name in env)
        if recipe and not curl:
            title = f"{recipe.tool} variables, from the {recipe.title} recipe"
            title += " and this profile" if own else ""
        else:
            title = "general prehole variables" + (", and this profile's own" if own else "")
        box.border_title = f" {title} "

    def _show_commands(
        self, proxy: ProxyServer, recipe: Recipe | None, curl: bool, kind: Shell
    ) -> None:
        windows = shell.beside_windows(kind, self.system)
        for box in self.query(Snippet):
            box.display = box.what == "vars" or kind is not Shell.dotenv  # a file runs nothing
            if not proxy.port:  # exec starts one of its own, and so knows its port
                box.display = box.display and box.what == "exec"
            if box.what == "exec" and curl and windows:
                box.display = False  # Windows would run it, and has no sh
        if kind is Shell.dotenv:
            return
        mode, header = proxy.profile.local_auth.mode, proxy.profile.local_auth.header
        once = "or in one go, nothing to set first"
        if recipe and not curl:
            run = shell.tool_line(recipe.example, kind)
            go = shell.exec_line(self.slug, recipe.exec_example, kind, self.system)
            if windows:
                once = "or in one go, with the program installed on Windows"
        else:
            trust = {"cacert": own_certificate(proxy), "system": self.system}
            run = shell.curl_line(mode, header, kind, **trust)
            go = shell.curl_exec(self.slug, mode, header, kind, **trust)
        set_line = shell.set_all(self.slug, kind, shell.current(system=self.system), self.system)
        prompt = "> " if kind is Shell.powershell else "$ "
        for what, title, command in (
            ("set", "set them all in this shell", set_line),
            ("run", "then run (needs the variables above)", run),
            ("exec", once, go),
        ):
            box = self.query_one(f"#{what}", Snippet)
            box.border_title = f" {title} "
            box.update(Text.assemble((prompt, style.MUTED), clean(command)))
            box.copies = command

    def _show_who(self, proxy: ProxyServer) -> None:
        mode = proxy.profile.local_auth.mode
        who = Text()
        passes_on = (
            "Prehole forwards the request with the real credentials so the backend "
            "authentication is not exposed to the calling app."
        )
        if mode == "none":
            who.append("No local credentials: ", style.GOLD)
            who.append(f"anything on this machine can use this proxy. {passes_on}", style.MUTED)
        else:
            what = "a username and password" if mode == "basic" else "a key in a header"
            who.append(
                f"Tools authenticate locally against prehole with {what}. {passes_on}", style.MUTED
            )
        if proxy.profile.listen.external:
            who.append("\nOther machines can reach this proxy.", style.GOLD)
        if proxy.profile.policy.read_only and missing_reads(proxy.profile):
            who.append(
                "\nRead-only refuses some reads this tool makes. Press 4 to let them by.",
                style.GOLD,
            )
        self.query_one("#who", Static).update(who)

    def _copy(self, what: str) -> None:
        box = self.query_one(f"#{what}", Snippet)
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy is None:
            return
        if not proxy.port and what != "exec":
            self.notify(_NO_PORT, severity="warning")
            return
        if not box.display:
            return
        named = {"vars": "connection settings", "set": "line"}.get(what, "command")
        self.prehole.copy(box.copies, named)

    def action_copy(self, what: str) -> None:
        self._copy(what)

    def on_snippet_clicked(self, message: Snippet.Clicked) -> None:
        self._copy(message.what)

    def action_view(self) -> None:
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy and recipe_with_tool(proxy):
            self.curl = not self.curl
            self.refresh_view()

    def action_shell(self) -> None:
        shells = prefs.SHELLS
        at = shells.index(prefs.shell_of(self.prehole.store.home))
        self._use(shells[(at + 1) % len(shells)])

    def _use(self, kind: Shell) -> None:
        prefs.keep_shell(self.prehole.store.home, kind)
        self.refresh_view()

    def on_choice_chosen(self, message: Choice.Chosen) -> None:
        if message.group == "shell":
            self._use(Shell(message.value))
        else:
            self.curl = message.value == "curl"
            self.refresh_view()

    def on_docs_link_asked(self, event: DocsLink.Asked) -> None:
        from prehole.tui.app import _browse  # here: app.py imports the screens

        self.notify(_WSL_GUIDE, title="the WSL guide", timeout=8, markup=False)
        self.app.run_worker(partial(_browse, _WSL_GUIDE), thread=True, exit_on_error=False)

    async def on_to_settings_clicked(self) -> None:
        await self.screen.run_action("tab('settings')")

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

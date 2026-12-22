"""The small windows: confirm, copy, sign in, ask for secrets, import a friend's profile."""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Generic, TypeVar, cast

from rich.style import Style
from rich.text import Text
from textual import events, on, work
from textual.app import ComposeResult
from textual.await_complete import AwaitComplete
from textual.binding import Binding, BindingType
from textual.color import Color
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Static
from textual.worker import Worker, WorkerCancelled, WorkerFailed

from prehole import style
from prehole.auth.discovery import AuthError
from prehole.auth.login import LoginFlow, login
from prehole.auth.oauth import secrets_locked
from prehole.profile import Profile
from prehole.secrets import Secrets, Token
from prehole.store import MAX_IMPORT_BYTES, SHARE_PREFIX, StoreError, import_warnings
from prehole.tui.traffic import clean
from prehole.tunnel import TunnelError

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp

DIALOG_CSS = f"""
Dialog {{ align: center middle; }}
.dialog {{
    width: 72; max-width: 96%; height: auto; max-height: 100%;
    background: {style.PANEL}; border: round {style.AMBER};
    border-title-color: {style.TEXT}; border-title-style: bold;
    padding: 1 2; scrollbar-size-vertical: 1;
}}
.dialog Static {{ width: 1fr; height: auto; }}
.dialog #waiting {{ height: auto; }}
.dialog .gap {{ margin-top: 1; }}
.dialog Input {{
    border: round {style.RIM}; background: {style.BG}; padding: 0 1; height: 3; width: 1fr;
}}
.dialog Input:focus {{ border: round {style.AMBER}; background-tint: transparent; }}
.dialog .buttons {{ height: 1; margin-top: 1; align-horizontal: right; }}
.dialog Button {{
    min-width: 12; margin-left: 2; padding: 0 1;
    background: {style.RIM}; color: {style.TEXT}; text-style: none;
}}
.dialog Button:hover {{ background: {style.RIM}; color: {style.AMBER}; }}
.dialog Button:focus {{ background: {style.AMBER}; color: {style.BG}; text-style: bold; }}
.dialog .hints {{ margin-top: 1; }}
"""


Result = TypeVar("Result")


def hints(*pairs: tuple[str, str]) -> Text:
    """The keys of a dialog, styled like the key bar."""
    out = Text()
    for key, does in pairs:
        out.append(key, f"bold {style.AMBER}").append(f" {does}   ", style.MUTED)
    return out


def muted(text: str) -> Text:
    return Text(text, style.MUTED)


class LongInput(Input):
    """An input for things that arrive wrapped over several lines: a paste keeps all of them."""

    def _on_paste(self, event: events.Paste) -> None:
        event.prevent_default()
        event.stop()
        text = "".join(line.strip() for line in event.text.splitlines())
        if self.selection.is_empty:
            self.insert_text_at_cursor(text)
        else:
            self.replace(text, *self.selection)


class Dialog(ModalScreen[Result], Generic[Result]):
    """A rounded box in the middle; subclasses fill it in `contents()`."""

    DEFAULT_CSS = DIALOG_CSS
    BINDINGS: ClassVar[list[BindingType]] = [Binding("escape", "dismiss_no", "close")]
    TITLE_TEXT = ""
    AUTO_FOCUS = ""  # each dialog says what has the focus
    answered = False  # the app answers for a dialog that is taken away before it has

    def __init__(self) -> None:
        super().__init__()
        # inline, so that the app's background for screens does not hide what is underneath
        self.styles.background = Color.parse(style.BG).with_alpha(0.75)

    @property
    def prehole(self) -> PreholeApp:
        return cast("PreholeApp", self.app)

    def compose(self) -> ComposeResult:
        box = VerticalScroll(classes="dialog", can_focus=False)
        box.border_title = Content(f" {clean(self.title_text())} ")
        with box:
            yield from self.contents()

    def title_text(self) -> str:
        return self.TITLE_TEXT

    def dismiss(self, result: Result | None = None) -> AwaitComplete:
        self.answered = True
        return super().dismiss(result)

    def contents(self) -> ComposeResult:
        yield from ()

    def on_mount(self) -> None:
        # else it was taken away, or the app was left, while it opened: not all of it is there
        if self.is_attached and not (self._pruning or self.answered):
            self.opened()

    def opened(self) -> None:
        """Give something the focus, and start whatever the dialog is for."""


class Confirm(Dialog[bool]):
    """Yes or no, with no on the focus: enter only says yes once someone has moved to it."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "dismiss_no", "no"),
        Binding("left", "app.focus_previous", "previous", show=False),
        Binding("right", "app.focus_next", "next", show=False),
    ]

    def __init__(self, title: str, detail: str, yes: str) -> None:
        super().__init__()
        self.heading, self.detail, self.yes = title, detail, yes

    def title_text(self) -> str:
        return self.heading

    def contents(self) -> ComposeResult:
        yield Static(Text(clean(self.detail, keep="\n")))
        with Horizontal(classes="buttons"):
            yield Button("cancel", id="no", compact=True)
            yield Button(Text(clean(self.yes)), id="yes", compact=True)

    def opened(self) -> None:
        self.query_one("#no", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "yes")

    def action_dismiss_no(self) -> None:
        self.dismiss(False)


class Info(Dialog[None]):
    """Something to read, and `c` to copy the part worth keeping."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape,enter,q", "dismiss_no", "close"),
        Binding("c", "copy", "copy"),
    ]

    def __init__(self, title: str, body: str | Text, copy_text: str) -> None:
        super().__init__()
        self.heading, self.text, self.to_copy = title, body, copy_text

    def title_text(self) -> str:
        return self.heading

    def contents(self) -> ComposeResult:
        body = self.text
        yield Static(Text(clean(body, keep="\n\t")) if isinstance(body, str) else body)
        yield Static(hints(("c", "copy"), ("esc", "close")), classes="hints")

    def action_copy(self) -> None:
        self.prehole.copy(self.to_copy, self.heading)

    def action_dismiss_no(self) -> None:
        self.dismiss(None)


class SignIn(Dialog[bool]):
    """Sign in to one proxy through the browser; closes itself once the token is saved."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "cancel", "cancel"),
        Binding("c", "copy", "copy the address"),
    ]

    def __init__(self, slug: str, *, open_browser: Callable[[str], bool] | None = None) -> None:
        super().__init__()
        self.slug = slug
        self._open_browser = open_browser
        self._flow: LoginFlow | None = None
        self._worker: Worker | None = None
        self.url = ""
        self.friendly = slug

    def title_text(self) -> str:
        try:
            self.friendly = self.prehole.store.load(self.slug).name
        except StoreError:
            self.friendly = self.slug
        return f"sign in to {self.friendly}"

    def contents(self) -> ComposeResult:
        yield Static(muted("finding the sign-in page…"), id="status")
        with Vertical(id="waiting", classes="gap"):
            yield Static(id="address")
            yield Static(
                muted("Browser on another machine? Paste the address it ends up on:"),
                classes="gap",
            )
            yield LongInput(placeholder="http://127.0.0.1:…/callback?code=…", id="paste")
            yield Static(id="problem")
        with Horizontal(classes="buttons", id="retry-row"):
            yield Button("try again", id="retry", compact=True)
        yield Static(
            hints(("c", "copy the address"), ("tab", "paste"), ("esc", "cancel")), classes="hints"
        )

    def opened(self) -> None:
        for widget in ("#waiting", "#retry-row"):
            self.query_one(widget).display = False
        self._begin()

    def _begin(self) -> None:
        self.query_one("#retry-row").display = False
        self.query_one("#waiting").display = False
        self.query_one("#status", Static).update(muted("finding the sign-in page…"))
        self.query_one("#problem", Static).update("")
        self.set_focus(None)
        self._worker = self._sign_in()

    @work(exclusive=True, group="sign-in", exit_on_error=False)
    async def _sign_in(self) -> None:
        store = self.prehole.store
        try:
            profile = store.load(self.slug)
            tunnels = self.prehole.supervisor.tunnels
            if profile.tunnel.via and profile.tunnel.sign_in:
                said = f"asking through {clean(profile.tunnel.via)}…"
                self.query_one("#status", Static).update(muted(said))
            if profile.oauth and profile.oauth.flow == "client_credentials":
                await login(self.slug, store, tunnels=tunnels)
            else:
                from prehole.tui.app import browse

                # shorter than the flow waits to hear whether it opened
                opener = self._open_browser or partial(browse, wait=0.8)
                async with LoginFlow(
                    self.slug, store, open_browser=opener, tunnels=tunnels
                ) as flow:
                    self._flow = flow
                    self._show_address(flow)
                    token = await flow.wait()
                await self._save(token)
        except (AuthError, StoreError, TunnelError, OSError) as error:
            self._fail(str(error))
            return
        finally:
            self._flow = None
        await self.prehole.supervisor.refresh()
        self.app.notify(f"signed in to {clean(self.friendly)}", timeout=3, markup=False)
        self.dismiss(True)

    async def _save(self, token: Token) -> None:
        def keep(current: Secrets) -> None:
            current.token = token

        async with secrets_locked(self.prehole.store, self.slug):
            self.prehole.store.update_secrets(self.slug, keep)

    def _show_address(self, flow: LoginFlow) -> None:
        self.url = flow.authorize_url
        said = "your browser is open"
        if not flow.browser_opened:
            self.app.copy_to_clipboard(self.url)
            said = "no browser here, so the address is copied"
        self.query_one("#status", Static).update(
            Text.assemble(("◌ ", style.GOLD), f"waiting for you: {said}")
        )
        # cut short, so it must not look like an address to the terminal: it is a link to all of it
        address = Text(clean(self.url).partition("://")[2])
        address.truncate(180, overflow="ellipsis")
        address.stylize(Style(color=style.MUTED, link=self.url))
        self.query_one("#address", Static).update(address)
        self.query_one("#waiting").display = True

    def _fail(self, message: str) -> None:
        self.query_one("#waiting").display = False
        self.query_one("#status", Static).update(
            Text.assemble(
                (f"{style.FAILED} that did not work\n\n", style.ROSE),
                (clean(f"{message[:1].upper()}{message[1:]}"), style.TEXT),
            )
        )
        self.query_one("#retry-row").display = True
        self.query_one("#retry", Button).focus()

    @on(Button.Pressed, "#retry")
    def _retry(self) -> None:
        self._begin()

    @on(Input.Submitted, "#paste")
    async def _pasted(self, event: Input.Submitted) -> None:
        if self._flow is None or not event.value.strip():
            return
        try:
            await self._flow.submit(event.value)
        except AuthError as error:
            # a wrong paste leaves the flow waiting; a refusal ends it and the worker reports it
            if self._flow is not None:
                self.query_one("#problem", Static).update(Text(clean(str(error)), style.ROSE))

    def on_paste(self, event: events.Paste) -> None:
        """A paste with nothing focused is meant for the only field there is."""
        if self._flow is not None:
            field = self.query_one("#paste", Input)
            field.focus()
            field.value = "".join(line.strip() for line in event.text.splitlines())

    def action_copy(self) -> None:
        if self.url:
            self.prehole.copy(self.url, "address")

    async def action_cancel(self) -> None:
        if self._worker and self._worker.is_running:
            self._worker.cancel()
            with contextlib.suppress(WorkerCancelled, WorkerFailed):
                await self._worker.wait()  # so the port is free when the dialog is gone
        self.dismiss(False)


class AskSecrets(Dialog[bool]):
    """Password fields for the `{secret:NAME}` values a profile still lacks."""

    BINDINGS: ClassVar[list[BindingType]] = [Binding("escape", "dismiss_no", "later")]

    def __init__(self, slug: str, names: list[str]) -> None:
        super().__init__()
        self.slug, self.names = slug, list(names)

    def title_text(self) -> str:
        return "what it needs to know"

    def contents(self) -> ComposeResult:
        yield Static(muted("Kept on this machine only, in a file no one else can read."))
        for i, name in enumerate(self.names):
            yield Static(Text(clean(name.replace("_", " "))), classes="gap")
            yield Input(password=True, id=f"secret-{i}")
        yield Static(id="problem")
        yield Static(hints(("enter", "save"), ("esc", "later")), classes="hints")

    def opened(self) -> None:
        self.query_one("#secret-0", Input).focus()

    async def on_input_submitted(self) -> None:
        fields = list(self.query(Input))
        empty = next((f for f in fields if not f.value), None)
        if empty is not None:
            empty.focus()
            return
        values = {name: field.value for name, field in zip(self.names, fields, strict=True)}

        def keep(current: Secrets) -> None:
            current.values = {**current.values, **values}

        try:
            self.prehole.store.update_secrets(self.slug, keep)
        except (StoreError, OSError) as error:
            self.query_one("#problem", Static).update(Text(clean(str(error)), style.ROSE))
            return
        await self.prehole.supervisor.refresh()
        self.dismiss(True)

    def action_dismiss_no(self) -> None:
        self.dismiss(False)


class ImportProfile(Dialog[str | None]):
    """Paste a share link or give a path; read what it will do, then save. Answers the new slug."""

    def __init__(self) -> None:
        super().__init__()
        self._profile: Profile | None = None

    def title_text(self) -> str:
        return "import from a friend"

    def contents(self) -> ComposeResult:
        yield Static(muted("A share link (prehole:…) or the path of a profile file."))
        yield LongInput(placeholder=f"{SHARE_PREFIX}…  or  ~/Downloads/api.toml", id="source")
        yield Static(id="summary", classes="gap")
        yield Static(hints(("enter", "import"), ("esc", "cancel")), classes="hints")

    def opened(self) -> None:
        self.query_one("#source", Input).focus()

    def _read(self, source: str) -> Profile:
        if not source.startswith(SHARE_PREFIX):
            try:
                with Path(source).expanduser().open("rb") as file:
                    source = file.read(MAX_IMPORT_BYTES + 1).decode("utf-8-sig")
            except (OSError, UnicodeError, RuntimeError, ValueError):
                raise StoreError("There is no readable file there.") from None
        return self.prehole.store.parse_import(source)

    def on_input_changed(self, event: Input.Changed) -> None:
        self._profile = None
        summary = self.query_one("#summary", Static)
        source = event.value.strip()
        if not source:
            summary.update("")
            return
        try:
            self._profile = self._read(source)
        except StoreError as error:
            summary.update(Text(clean(str(error)), style.MUTED))
            return
        summary.update(describe(self._profile))

    async def on_input_submitted(self) -> None:
        if self._profile is None:
            return
        store = self.prehole.store
        profile = self._profile.model_copy(deep=True)
        taken = {p.listen.port for p in store.load_all()[0].values()}
        if profile.listen.port in taken:
            profile.listen.port = 0
        try:
            slug = store.create(profile)
        except (StoreError, OSError) as error:
            self.query_one("#summary", Static).update(Text(clean(str(error)), style.ROSE))
            return
        self._profile = None
        await self.prehole.supervisor.refresh()
        self.dismiss(slug)

    def action_dismiss_no(self) -> None:
        self.dismiss(None)


def describe(profile: Profile) -> Text:
    """What a profile is and what to watch out for, before it is saved."""
    rows = [("name", profile.name), ("goes to", profile.url)]
    if profile.oauth:
        rows.append(("sign-in", profile.oauth.issuer or profile.oauth.token_url))
    rows.append(("writes", "refused (read-only)" if profile.policy.read_only else "allowed"))
    out = Text()
    for label, value in rows:
        out.append(f"{label:<9}", style.MUTED).append(f"{clean(value)}\n")
    for warning in import_warnings(profile):
        out.append("\n! ", style.GOLD).append(clean(warning), style.TEXT)
    return out

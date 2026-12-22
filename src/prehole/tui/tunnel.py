"""The screens of a tunnel: where it stands, what it asks, and trying it."""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, ClassVar, cast

from rich.text import Text
from textual import events, on, work
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Input, Static

from prehole import style
from prehole.engine.server import ProxyServer, ProxyState
from prehole.profile import Tunnel
from prehole.secrets import Secrets
from prehole.tui.dialogs import Dialog, Info, hints, muted
from prehole.tui.toggle import Toggle
from prehole.tui.traffic import clean
from prehole.tunnel import Answer, Kind, Lease, Need, Question, TunnelState, TunnelStatus
from prehole.tunnel.check import CheckResult, check
from prehole.via import parse_via

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp

# the engine says what to type in a terminal; here there is a key for it
_COMMAND = re.compile(r" \(run prehole tunnel[^)]*\)$")
QUIET = 1.5  # seconds without typing in a field before a question may take the keyboard


def why(status: TunnelStatus) -> str:
    """The status's own words, without the terminal's advice."""
    return clean(_COMMAND.sub("", status.detail))


def far(via: str) -> str:
    """A short name for the far end: the machine, or for a SOCKS tunnel its port here."""
    try:
        found = parse_via(via)
    except ValueError:
        return clean(via)
    return f"socks:{found.port}" if found.scheme == "socks5" else found.host


def socks(via: str) -> str:
    """The SOCKS proxy's address when `via` is one: nobody knows which machine is beyond it."""
    return via.removeprefix("socks5://") if via.startswith("socks5://") else ""


def through(via: str) -> str:
    """ "through bastion", or "through the tunnel at 127.0.0.1:1080"."""
    at = socks(via)
    return f"through the tunnel at {clean(at)}" if at else f"through {clean(far(via))}"


def latency(status: TunnelStatus) -> str:
    return "" if status.latency_ms is None else style.human_ms(status.latency_ms)


def line(status: TunnelStatus, *, key: bool = True) -> Text:
    """Where a tunnel stands, in a sentence."""
    host = clean(far(status.via))
    press = "press T · " if key else ""
    if status.state is TunnelState.OPEN:
        out = Text.assemble(("● ", style.TEAL), (through(status.via), style.MUTED))
        if took := latency(status):
            out.append(f" · {took} away", style.MUTED)
        return out
    if status.state is TunnelState.CONNECTING:
        said = why(status) or f"connecting to {host}…"
        return Text(f"◌ {said}", style.GOLD)
    if status.state is TunnelState.BROKEN:
        return Text(f"✕ retrying: {why(status)}", style.GOLD)
    if status.state is TunnelState.NEEDS_YOU:
        if status.need is Need.CHANGED_KEY:
            return Text(f"✕ host key not as expected: {press}{why(status)}", f"bold {style.ROSE}")
        return Text(f"◌ tunnel needs you: {press}{why(status)}", f"bold {style.ROSE}")
    return Text(f"○ the tunnel to {host} opens with the proxy", style.MUTED)


def trouble(proxy: ProxyServer) -> Text | None:
    """The line a card shows in place of its sign-in while the tunnel is not open."""
    status = proxy.tunnel_status()
    if status is None or status.state in (TunnelState.OPEN, TunnelState.CLOSED):
        return None
    return line(status)


def needs_you(proxy: ProxyServer) -> bool:
    status = proxy.tunnel_status()
    return status is not None and status.state is TunnelState.NEEDS_YOU


def poke(app: PreholeApp, slug: str, *, explain: bool = True) -> None:
    """`T`: try the tunnel again, which asks again for what it needs.

    When the attempt fails with nothing to ask, all it said is shown (`explain`).
    """
    proxy = app.supervisor.proxies.get(slug)
    if proxy is None:
        return
    status = proxy.tunnel_status()

    def say(message: str, **more: str) -> None:
        app.notify(clean(message), timeout=4, markup=False, **more)  # ty: ignore[invalid-argument-type]

    if status is None:
        say("no tunnel: requests leave from this machine")
    elif proxy.tunnel is None:
        say("open it first: the tunnel opens with the proxy", severity="warning")
    elif status.state is TunnelState.OPEN:
        say(f"the tunnel {through(status.via)} is open")
    elif status.state is TunnelState.CONNECTING:
        say(why(status) or f"still connecting to {far(status.via)}…")
    else:
        say(f"trying {far(status.via)} again")
        again = _again(app, proxy, explain)
        app.run_worker(again, group=f"tunnel-{slug}", exclusive=True, exit_on_error=False)


async def _again(app: PreholeApp, proxy: ProxyServer, explain: bool) -> None:
    lease, screen, asked = proxy.tunnel, app.screen, app.asker.shown
    assert lease is not None  # noqa: S101
    lease.retry()
    await lease.ready()
    status = proxy.tunnel_status()
    if proxy.tunnel is not lease or status is None or status.state is TunnelState.OPEN:
        return
    # a question has had its say; and nobody who has moved on is interrupted
    if explain and app.asker.shown == asked and app.screen is screen:
        said = why(status)
        if status.state is TunnelState.BROKEN:
            then = "Prehole keeps trying by itself."
        else:
            then = "Put that right, then press T again."
        title = f"{clean(proxy.profile.name)}: the tunnel"
        app.push_screen(Info(title, f"{said}\n\n{then}", said))


class PasteInput(Input):
    """One line, into which an ssh command wrapped over several pastes whole."""

    def _on_paste(self, event: events.Paste) -> None:
        event.prevent_default()
        event.stop()
        text = " ".join(part.strip().removesuffix("\\").strip() for part in event.text.splitlines())
        if self.selection.is_empty:
            self.insert_text_at_cursor(text.strip())
        else:
            self.replace(text.strip(), *self.selection)


# -- questions ----------------------------------------------------------------------------------


class Ask(Dialog[Answer | None]):
    """One thing a tunnel needs from a person; None is "not now"."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "dismiss_no", "not now"),
        Binding("left", "app.focus_previous", "previous", show=False),
        Binding("right", "app.focus_next", "next", show=False),
    ]
    GRACE: ClassVar[float] = 0.4  # seconds in which an enter meant for elsewhere is ignored
    DEFAULT_CSS = f"""
    Ask #fingerprint {{ color: {style.AMBER}; }}
    Ask #keep {{ height: 1; margin-top: 1; }}
    Ask #keep Static {{ width: 1fr; color: {style.MUTED}; }}
    Ask #keep Toggle {{ margin-right: 2; }}
    Ask #said {{ height: auto; scrollbar-size-vertical: 1; }}
    """

    def __init__(self, question: Question, proxy: str) -> None:
        super().__init__()
        self.question, self.proxy = question, proxy
        self._opened = float("inf")

    def title_text(self) -> str:
        what = {
            Kind.HOST_KEY: "a machine you have not met",
            Kind.PASSWORD: "password",
            Kind.PASSPHRASE: "passphrase",
            Kind.PROMPT: "it asks",
        }[self.question.kind]
        return f"{self.proxy}: {what}"

    def contents(self) -> ComposeResult:
        q = self.question
        host = clean(q.host)
        said = f"{self.proxy[:1].upper()}{self.proxy[1:]} sends its requests from {host}."
        yield Static(Text(said, style.TEXT))
        if q.kind is Kind.HOST_KEY:
            kind = clean(q.key_type)
            name = next((n for n in ("ed25519", "ecdsa", "rsa") if n in kind), "ed25519")
            yield Static(muted(f"Its {kind} key has this fingerprint:"), classes="gap")
            yield Static(Text(clean(q.fingerprint)), id="fingerprint")
            yield Static(
                Text(
                    "Compare it with what the machine's owner gives you, or run this there:\n"
                    f"ssh-keygen -lf /etc/ssh/ssh_host_{name}_key.pub",
                    style.MUTED,
                ),
                classes="gap",
            )
            yield Static(Text("Trust it only if they match.", style.GOLD), classes="gap")
            with Horizontal(classes="buttons"):
                yield Button("not now", id="no", compact=True)
                yield Button("they match, trust it", id="yes", compact=True)
            keys = (("←→", "move"), ("enter", "choose"), ("esc", "not now"))
            yield Static(hints(*keys), classes="hints")
            return
        if q.wrong:
            yield Static(Text("That was not accepted. Try again.", style.ROSE), classes="gap")
        # the server's words, lines and all; long ones scroll so that the box stays in sight
        with VerticalScroll(id="said", classes="gap"):
            yield Static(Text(clean(q.text, keep="\n")))
        yield Input(password=not q.echo, id="answer")
        if q.can_remember:
            with Horizontal(id="keep"):
                yield Toggle(q.remembered)
                yield Static("keep it on this machine, in the proxy's secrets")
        yield Static(hints(("enter", "send"), ("esc", "not now")), classes="hints")

    def opened(self) -> None:
        self._opened = time.monotonic()
        if self.question.kind is Kind.HOST_KEY:
            self.query_one("#no", Button).focus()
        else:
            self.query_one("#answer", Input).focus()
            self._fit()

    def on_resize(self) -> None:
        self._fit()

    def _fit(self) -> None:
        for said in self.query("#said"):
            said.styles.max_height = max(3, self.app.size.height - 17)
            said.scroll_end(animate=False)  # what is asked for comes last

    @property
    def _too_soon(self) -> bool:
        return time.monotonic() - self._opened < self.GRACE

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if self._too_soon:
            return
        self.dismiss(Answer("yes") if event.button.id == "yes" else None)

    @on(Input.Submitted, "#answer")
    def _send(self, event: Input.Submitted) -> None:
        if self._too_soon:
            return
        keep = self.question.can_remember and self.query_one(Toggle).value
        self.dismiss(Answer(event.value, remember=keep))

    def action_dismiss_no(self) -> None:
        self.dismiss(None)


class Asker:
    """The app's answer to `TunnelPool.asker`: a dialog over whatever is open.

    The pool asks one thing at a time. A question waits while someone is typing in a field.
    When the tunnel goes, the call is cancelled and the dialog goes with it; going to another
    screen answers it "not now" (`PreholeApp.push_screen`).
    """

    def __init__(self, app: PreholeApp) -> None:
        self.app = app
        self.ready = asyncio.Event()  # there is a screen to put a dialog over
        self.shown = 0  # how many questions have been put to the person

    async def __call__(self, question: Question) -> Answer | None:
        await self.ready.wait()
        proxy = self.app.supervisor.proxies.get(question.profile)
        dialog = Ask(question, clean(proxy.profile.name) if proxy else "this new proxy")
        answered: asyncio.Future[Answer | None] = asyncio.get_running_loop().create_future()

        def done(answer: Answer | None) -> None:
            if not answered.done():
                answered.set_result(answer)

        def show() -> None:
            if answered.done():
                return
            if (wait := self.app.typed_at + QUIET - time.monotonic()) > 0:
                self.app.set_timer(min(wait, 0.1), show)  # enter or tab ends it early
                return
            self.shown += 1
            self.app.push_screen(dialog, done)

        # through the app's own queue: a tunnel's task is not one of its widgets
        self.app.call_later(show)
        try:
            return await answered
        finally:
            if not answered.done() or answered.cancelled():
                self.app.call_later(self._drop, dialog)

    def _drop(self, dialog: Ask) -> None:
        # never buried: whatever is opened over a question dismisses it first
        if self.app.screen is dialog:
            dialog.dismiss(None)


# -- the settings' state and test ---------------------------------------------------------------


def saver(app: PreholeApp, slug: str) -> Callable[[str, str], None]:
    def keep(name: str, value: str) -> None:
        def change(secrets: Secrets) -> None:
            secrets.values[name] = value

        app.store.update_secrets(slug, change)

    return keep


class TunnelPanel(Vertical):
    """Under the tunnel's settings: where it stands, a test, and another go."""

    DEFAULT_CSS = f"""
    TunnelPanel {{ height: auto; margin-top: 1; }}
    TunnelPanel #state, TunnelPanel #result {{ height: auto; width: 1fr; }}
    TunnelPanel Horizontal {{ height: 1; margin-bottom: 0; }}
    TunnelPanel Button {{ margin-right: 2; min-width: 11; }}
    TunnelPanel.off Horizontal, TunnelPanel.off #result {{ display: none; }}
    TunnelPanel #result {{ color: {style.MUTED}; }}
    """

    def __init__(self, slug: str) -> None:
        super().__init__()
        self.slug = slug
        self._shown = ""  # the settings the last test was of

    @property
    def prehole(self) -> PreholeApp:
        return cast("PreholeApp", self.app)

    def compose(self) -> ComposeResult:
        yield Static(id="state")
        with Horizontal():
            yield Button("test it", id="test", compact=True)
            yield Button("try again", id="again", compact=True)
        yield Static(id="result")

    def on_mount(self) -> None:
        self.show()

    def show(self) -> None:
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy is None or not self.query("#state"):
            return
        settings = proxy.profile.tunnel
        status = proxy.tunnel_status()
        self.set_class(status is None, "off")
        if str(settings) != self._shown:
            self._shown = str(settings)
            self.query_one("#result", Static).update("")
        if status is None:
            said = Text("Requests leave from this machine.", style.MUTED)
        elif proxy.state is not ProxyState.RUNNING:
            said = line(status)
        else:
            said = line(status, key=False)
        self.query_one("#state", Static).update(said)
        again = status is not None and status.state in (TunnelState.BROKEN, TunnelState.NEEDS_YOU)
        self.query_one("#again").display = again

    @on(Button.Pressed, "#again")
    def _again(self) -> None:
        poke(self.prehole, self.slug, explain=False)  # it is all on show here

    @on(Button.Pressed, "#test")
    def _test(self) -> None:
        self.run_test()

    @work(exclusive=True, group="tunnel-test", exit_on_error=False)
    async def run_test(self) -> None:
        app = self.prehole
        proxy = app.supervisor.proxies.get(self.slug)
        if proxy is None or not proxy.profile.tunnel.via:
            return
        profile = proxy.profile
        result = self.query_one("#result", Static)
        result.update(Text(f"◌ testing {through(profile.tunnel.via)}…", style.GOLD))
        lease = app.supervisor.tunnels.lease(
            profile.tunnel,
            app.store.home,
            slug=self.slug,
            connect_timeout=profile.backend.connect_timeout,
            secrets=lambda: app.store.secrets(self.slug).values,
            save=saver(app, self.slug),
        )
        try:
            if lease.status.state in (TunnelState.BROKEN, TunnelState.NEEDS_YOU):
                lease.retry()
            result.update(verdict(await check(lease, profile.url, profile.backend)))
        finally:
            await lease.release()


def verdict(found: CheckResult) -> Text:
    """What a test of the tunnel found."""
    host = clean(far(found.status.via))
    detail = clean(_COMMAND.sub("", found.detail))
    if found.status.state is not TunnelState.OPEN:
        return Text(f"✕ could not get through: {detail or 'the tunnel did not open'}", style.ROSE)
    took = latency(found.status)
    out = Text.assemble(("✓ ", style.TEAL), f"open: {host}" + (f", {took} away" if took else ""))
    if found.answers:
        out.append(f" · the backend answers from there ({detail})", style.MUTED)
    else:
        out.append(f"\n✕ but the backend does not answer from {host}: {detail}", style.ROSE)
    return out


# -- the wizard's question ----------------------------------------------------------------------


class Reach:
    """Where the wizard's requests leave from, and its hold on that tunnel while asking about."""

    def __init__(self, app: PreholeApp) -> None:
        self.app = app
        self.settings: Tunnel | None = None
        self.lease: Lease | None = None
        self.secrets: dict[str, str] = {}  # typed and to be kept, for the profile to be made

    async def use(self, settings: Tunnel | None) -> None:
        if settings != self.settings:
            self.settings = settings
            self.secrets.clear()
            await self.release()

    async def open(
        self,
        connect_timeout: float,
        listener: Callable[[TunnelStatus], None],
        *,
        again: bool,
    ) -> TunnelStatus:
        """Connect, asking what has to be asked. `again` when a person asked for another go."""
        assert self.settings is not None  # noqa: S101
        if self.lease is None:
            self.lease = self.app.supervisor.tunnels.lease(
                self.settings,
                self.app.store.home,
                slug="",
                connect_timeout=connect_timeout,
                secrets=lambda: self.secrets,
                save=self.secrets.__setitem__,
                listener=listener,
            )
        if again and self.lease.status.state in (TunnelState.BROKEN, TunnelState.NEEDS_YOU):
            self.lease.retry()  # sends again what was refused: only on a person's word
        return await self.lease.ready()

    async def release(self) -> None:
        lease, self.lease = self.lease, None
        if lease is not None:
            await lease.release()

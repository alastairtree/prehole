"""One proxy on the surface: where it goes, what is falling through it, and what it needs.

The things a person can do to a proxy live here too, so the card and the command palette
do them the same way.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, ClassVar, cast
from urllib.parse import urlsplit

from rich.cells import cell_len
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal
from textual.widget import Widget

from prehole import shell, style
from prehole.auth.base import AuthState
from prehole.engine.events import Event, EventKind, Verdict
from prehole.engine.server import ProxyServer, ProxyState
from prehole.profile import Profile
from prehole.store import Broken, StoreError, missing_secrets, placeholders
from prehole.tui import prefs, tunnel
from prehole.tui.connect import variables
from prehole.tui.lane import Lane
from prehole.tui.traffic import clean

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp
    from prehole.tui.base import Keys

_BARS = "▁▂▃▄▅▆▇█"
_SOON = 15 * 60  # seconds before a sign-in ends when it starts to matter


def shorten(text: str, width: int) -> str:
    """Cut the middle out of a long name or address, keeping both ends."""
    if cell_len(text) <= width:
        return text
    if width < 2:
        return "…"[:width]
    tail = (width - 1) // 2
    head = width - 1 - tail
    while head and cell_len(text[:head]) + cell_len(text[len(text) - tail :]) > width - 1:
        head -= 1
    return f"{text[:head]}…{text[len(text) - tail :] if tail else ''}"


def sparkline(counts: list[int]) -> Text:
    top = max(1, *counts) if counts else 1
    out = Text()
    for count in counts:
        if count:
            out.append(_BARS[max(1, round(count / top * (len(_BARS) - 1)))], style.AMBER)
        else:
            out.append(_BARS[0], style.RIM)
    return out


def local_address(proxy: ProxyServer) -> str:
    port = proxy.port or "····"
    return f"{'https://' if proxy.profile.listen.https else ''}127.0.0.1:{port}"


def backend_address(url: str) -> str:
    parts = urlsplit(url)
    plain = "http://" if parts.scheme == "http" else ""
    return f"{plain}{parts.netloc}{parts.path}"


def needs_person(proxy: ProxyServer) -> bool:
    return proxy.authenticator.status().state is AuthState.SIGN_IN or tunnel.needs_you(proxy)


def show_hop(lane: Lane, proxy: ProxyServer) -> None:
    """Put the far end of the tunnel, if there is one, in the lane's hole."""
    status = proxy.tunnel_status()
    if status is None:
        lane.set_hop("")
    else:
        lane.set_hop(clean(tunnel.far(status.via)), status.state)


def token_line(proxy: ProxyServer, now: float | None = None, *, fix: str = "e") -> Text:
    """How this proxy's requests are signed, and whether that needs anyone."""
    now = time.time() if now is None else now
    profile = proxy.profile
    if profile.oauth is None:
        if missing := missing_secrets(profile, proxy.secrets):
            what = "key" if len(missing) == 1 else "keys"
            return Text(f"✕ needs its {what}: press {fix}", style.ROSE)
        unset = sorted(n for k, n in placeholders(profile) if k == "env" and n not in os.environ)
        if unset:
            return Text(f"✕ needs ${clean(unset[0])} in the environment: press e", style.ROSE)
        if profile.signs_requests:
            return Text.assemble(("● ", style.TEAL), ("key added by prehole", style.MUTED))
        return Text("· no sign-in needed", style.MUTED)

    status = proxy.authenticator.status()
    if status.state is AuthState.SIGN_IN:
        return Text("◌ needs you: press l to sign in", f"bold {style.ROSE}")
    if status.state is AuthState.REFRESHING:
        return Text(f"◌ {clean(status.detail) or 'getting a token'}", style.GOLD)
    if status.obtained_at is None:
        return Text("● ready to get a token", style.MUTED)

    token = proxy.secrets.token
    renews = profile.oauth.flow == "client_credentials" or bool(token and token.refresh_token)
    who = f"signed in as {shorten(clean(status.user), 28)}" if status.user else "signed in"
    colour, then = style.TEAL, ""
    ends = status.refresh_expires_at if renews else status.expires_at
    if status.detail:
        colour, then = style.GOLD, "refresh failed, will retry"
    elif ends is not None and ends - now < _SOON:
        colour, then = style.GOLD, f"sign in again within {style.human_age(ends - now)}"
    elif status.expires_at is not None:
        verb = "renews" if renews else "ends"
        left = status.expires_at - now
        then = f"{verb} in {style.human_age(left)}" if left > 0 else "renews on next request"
    out = Text.assemble(("● ", colour), (who, style.MUTED if colour == style.TEAL else colour))
    if then:
        out.append(f" · {then}", style.MUTED if colour == style.TEAL else colour)
    return out


def stats_line(proxy: ProxyServer, width: int) -> Text:
    stats = proxy.stats
    cells = 24 if width >= 90 else 16 if width >= 70 else 10
    out = sparkline(stats.per_second(cells))
    latency = stats.latency.p50
    right = Text(style.human_ms(latency) if latency is not None else "", style.MUTED)
    room = width - right.cell_len - (2 if right else 0)

    parts: list[Text] = []
    refused = stats.denied + stats.unauthorized
    if refused:
        parts.append(Text(f"⊘ {refused} refused", style.ROSE))
    if stats.errors:
        parts.append(Text(f"✕ {stats.errors} failed", style.ROSE))
    trouble = len(parts)
    for method, count in stats.by_method.most_common(4):
        label = Text.assemble(
            (clean(method), style.method_style(method)), (f" {count}", style.TEXT)
        )
        parts.insert(len(parts) - trouble, label)
    if not stats.total and not stats.active:
        parts = [Text("quiet so far", style.MUTED)]
    # trouble is what must not fall off the end: drop the rarest methods first
    while parts and out.cell_len + sum(p.cell_len + 2 for p in parts) > room:
        del parts[max(0, len(parts) - trouble - 1)]
    for part in parts:
        out.append("  ").append_text(part)
    out.append(" " * max(0, width - out.cell_len - right.cell_len))
    return out.append_text(right)


# -- doing things to a proxy -------------------------------------------------------------------


def _named(app: PreholeApp, slug: str) -> str:
    proxy = app.supervisor.proxies.get(slug)
    return proxy.profile.name if proxy else slug


def _run(app: PreholeApp, work: Callable[[], object]) -> None:
    """Run something that touches profiles; say what went wrong instead of crashing."""

    async def guarded() -> None:
        try:
            result = work()
            if hasattr(result, "__await__"):
                await result  # ty: ignore[invalid-await]
        except (StoreError, OSError) as error:
            app.notify(clean(str(error)), severity="error", markup=False)

    app.run_worker(guarded(), group="proxies", exit_on_error=False)


def toggle_open(app: PreholeApp, slug: str) -> None:
    async def work() -> None:
        proxy = app.supervisor.proxies.get(slug)
        if proxy is None:
            return
        if proxy.state is ProxyState.RUNNING:
            await app.supervisor.disable(slug)
            return
        await app.supervisor.enable(slug)
        proxy = app.supervisor.proxies.get(slug)
        if proxy and proxy.state is ProxyState.ERROR:
            fix = " · press e to change it" if "port" in proxy.error else ""
            said = clean(f"{proxy.profile.name}: {proxy.error}{fix}")
            app.notify(said, severity="error", markup=False)

    _run(app, work)


def toggle_read_only(app: PreholeApp, slug: str) -> None:
    async def work() -> None:
        def change(profile: Profile) -> Profile:
            profile.policy.read_only = not profile.policy.read_only
            return profile

        profile = app.store.update(slug, change)
        await app.supervisor.refresh()
        now = "read-only" if profile.policy.read_only else "letting writes through"
        app.notify(f"{clean(profile.name)} is {now}", timeout=2, markup=False)
        app.found("read-only")

    _run(app, work)


def duplicate(app: PreholeApp, slug: str) -> None:
    async def work() -> None:
        new = app.store.duplicate(slug)
        await app.supervisor.refresh()
        app.notify(f"{clean(app.store.load(new).name)} is ready", timeout=2, markup=False)
        app.found("duplicate")
        focus = getattr(app.screen, "focus_proxy", None)
        if focus:
            focus(new)

    _run(app, work)


def remove(app: PreholeApp, slug: str) -> None:
    from prehole.tui.dialogs import Confirm

    name = shorten(_named(app, slug), 40)

    async def work() -> None:
        app.store.delete(slug)
        for screen in app.screen_stack:
            if getattr(screen, "slug", "") == slug:
                screen.__dict__["deleted_here"] = True  # it need not say that someone did
        await app.supervisor.refresh()
        app.notify(f"the {name} proxy is deleted", timeout=3, markup=False)

    def answered(yes: bool | None) -> None:
        if yes:
            _run(app, work)

    app.push_screen(
        Confirm(
            f"fill in {name}'s hole?",
            "The proxy's settings, secrets and sign-in are deleted. This cannot be undone. "
            "Its logs are kept.",
            f"delete {name} proxy",
        ),
        answered,
    )


def share(app: PreholeApp, slug: str) -> None:
    from prehole.tui.dialogs import Info

    def work() -> None:
        link = app.store.share_link(slug)
        body = Text(link, style.TEAL, overflow="fold")
        body.append("\n\nIt holds no passwords, keys or tokens.\n", style.TEXT)
        body.append(
            f"The same thing as a file: {clean(str(app.store.home.profile_file(slug)))}",
            style.MUTED,
        )
        app.push_screen(Info(f"link to {shorten(_named(app, slug), 40)}", body, link))
        app.found("share")

    _run(app, work)


def copy_env(app: PreholeApp, slug: str) -> None:
    proxy = app.supervisor.proxies.get(slug)
    if proxy is None:
        return
    if not proxy.port:
        app.notify("open it first: it picks its port when it opens", severity="warning")
        return
    lines = shell.assignments(variables(proxy), prefs.shell_of(app.store.home))
    app.copy("\n".join(lines) + "\n", "connection settings")


def sign_in(app: PreholeApp, slug: str) -> None:
    proxy = app.supervisor.proxies.get(slug)
    if proxy is None:
        return
    if proxy.profile.oauth is not None:
        app.sign_in(slug)
    elif missing_secrets(proxy.profile, proxy.secrets):
        app.dig(slug, "signin")  # where keys are given
    else:
        app.notify(f"{clean(proxy.profile.name)} has no sign-in", timeout=2, markup=False)


# -- the cards ---------------------------------------------------------------------------------


class _Line(Widget):
    """A line of text worked out when drawn, so it always fits the width there is."""

    DEFAULT_CSS = "_Line { height: 1; width: 1fr; } _Line.wraps { height: auto; }"

    def __init__(self, draw: Callable[[int], Text], *, id: str) -> None:
        super().__init__(id=id)
        self._draw = draw

    def render(self) -> Text:
        text = self._draw(self.size.width)
        wraps = self.has_class("wraps")
        text.no_wrap, text.overflow = not wraps, "fold" if wraps else "ellipsis"
        return text


class Card(Widget, can_focus=True):
    """A focusable box in the list, with its title filling the top border."""

    DEFAULT_CSS = f"""
    Card {{
        height: auto; border: round {style.RIM}; padding: 0 1; border-title-color: {style.TEXT};
    }}
    Card:focus {{ border: round {style.AMBER}; }}
    """
    KEYS: ClassVar[Keys] = []
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("up,k", "screen.move(-1)", "card above", show=False),
        Binding("down,j", "screen.move(1)", "card below", show=False),
    ]

    slug: str

    @property
    def prehole(self) -> PreholeApp:
        return cast("PreholeApp", self.app)

    def title(self) -> tuple[Text, Text]:
        """The left and right ends of the top border."""
        return Text(), Text()

    def draw_title(self) -> None:
        room = self.outer_size.width - 6
        if room < 10:
            return
        left, right = self.title()
        left.truncate(room - right.cell_len - (1 if right else 0), overflow="ellipsis")
        if right:
            rule = style.AMBER if self.has_focus else style.RIM
            fill = room - left.cell_len - right.cell_len - 2
            left.append(" ").append("─" * max(0, fill), rule).append(" ").append_text(right)
        self.border_title = left

    def on_resize(self) -> None:
        self.draw_title()

    def on_focus(self) -> None:
        self.draw_title()
        self.scroll_visible(animate=False)

    def on_blur(self) -> None:
        self.draw_title()

    def on_click(self, event: events.Click) -> None:
        if event.chain == 2:
            self.run_worker(self.run_action("dig"))

    def action_dig(self) -> None:
        pass


class ProxyCard(Card):
    """A proxy: its lane, its numbers and its sign-in."""

    DEFAULT_CSS = """
    ProxyCard Horizontal { height: 1; }
    ProxyCard #near, ProxyCard #far { width: auto; }
    ProxyCard Lane { margin: 0 1; }
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("enter", "dig", "dig in"),
        Binding("space", "open_shut", "open or shut"),
        Binding("l", "sign_in", "sign in"),
        Binding("c", "connect", "connect (copy the settings)"),
        Binding("r", "read_only", "read-only on or off"),
        Binding("d", "duplicate", "duplicate"),
        Binding("e", "edit", "edit settings"),
        Binding("s", "share", "share"),
        Binding("T", "tunnel", "try the tunnel again"),
        Binding("delete,backspace", "remove", "delete it (asks first)"),
    ]

    def __init__(self, slug: str) -> None:
        super().__init__()
        self.slug = slug

    @property
    def proxy(self) -> ProxyServer | None:
        return self.prehole.supervisor.proxies.get(self.slug)

    @property
    def is_open(self) -> bool:
        proxy = self.proxy
        return proxy is not None and proxy.state is ProxyState.RUNNING

    def keys(self) -> Keys:
        proxy = self.proxy
        sign_in: Keys = []
        if proxy and proxy.profile.oauth:
            sign_in = [("l", "sign in")]
        elif proxy and missing_secrets(proxy.profile, proxy.secrets):
            sign_in = [("l", "add key")]
        third = ("r", "read-only")
        if proxy and proxy.tunnel and tunnel.trouble(proxy):
            third = ("T", "try tunnel")
        if proxy and proxy.state is ProxyState.ERROR and "port" in proxy.error:
            door = ("e", "change port")  # space would only say the same again
        else:
            door = ("space", "shut" if self.is_open else "open")
        return [
            ("enter", "dig in"),
            door,
            *sign_in,
            ("c", "connect"),
            third,
            ("n", "new"),
            # where there is room: it is in the settings and in ctrl+p too
            *([("delete", "delete")] if self.app.size.width >= 100 else []),
        ]

    def compose(self) -> ComposeResult:
        with Horizontal():
            yield _Line(self._near, id="near")
            yield Lane(open=self.is_open, motion=self.prehole.motion)
            yield _Line(self._far, id="far")
        yield _Line(self._second, id="second")
        yield _Line(self._third, id="third")

    def on_mount(self) -> None:
        self.update()

    def update(self) -> None:
        """Bring the card in step with its proxy."""
        proxy = self.proxy
        if proxy is None or not self.query("#third"):  # gone, or not composed yet
            return
        is_open = proxy.state is ProxyState.RUNNING
        lane = self.query_one(Lane)
        if lane.open != is_open:
            lane.set_open(is_open)
        lane.display = is_open
        show_hop(lane, proxy)
        self.query_one("#third").display = is_open
        self.set_class(not is_open, "shut")
        self._fit()
        self.draw_title()
        # why a tunnel is not open must be readable whole, however long
        third = self.query_one("#third")
        third.set_class(not proxy.error and tunnel.trouble(proxy) is not None, "wraps")
        for line in self.query(_Line):
            line.refresh(layout=line is third)

    def on_resize(self) -> None:
        self._fit()
        self.draw_title()

    def _fit(self) -> None:
        proxy = self.proxy
        if proxy is None:
            return
        width = self.content_size.width or 60
        near = local_address(proxy)
        room = width - cell_len(near) - 2  # the gaps each side of the lane
        lane = 14 if width < 90 else max(20, width * 2 // 5) if self.is_open else 3
        status = proxy.tunnel_status()
        if status and self.is_open:  # the far end's name has to fit in the hole
            lane = max(lane, min(cell_len(clean(tunnel.far(status.via))), 20) + 10)
        far = min(cell_len(backend_address(proxy.profile.url)), max(8, room - lane))
        if not self.is_open:
            far = min(cell_len(self._onward(proxy)), room + 1)
        for name, size in (("#near", cell_len(near) + (0 if self.is_open else 1)), ("#far", far)):
            line = self.query_one(name)
            line.styles.width = size
            line.refresh(layout=True)

    def title(self) -> tuple[Text, Text]:
        proxy = self.proxy
        if proxy is None:  # on its way out
            return Text(), Text()
        if proxy.state is ProxyState.ERROR:
            glyph, colour = style.FAILED, style.ROSE
        elif proxy.state is ProxyState.STOPPED:
            glyph, colour = style.OFF, style.MUTED
        elif needs_person(proxy):
            glyph, colour = style.NEEDS_SIGN_IN, style.ROSE
        else:
            glyph, colour = style.RUNNING, style.AMBER
        name_style = f"bold {style.TEXT}" if proxy.state is not ProxyState.STOPPED else style.MUTED
        left = Text.assemble((glyph, colour), " ", (clean(proxy.profile.name), name_style))
        right = Text()
        if proxy.profile.policy.read_only:
            right.append(f" {style.READ_ONLY} read-only ", f"bold {style.BG} on {style.TEAL}")
        return left, right

    def _near(self, width: int) -> Text:
        proxy = self.proxy
        if proxy is None:
            return Text()
        return Text(local_address(proxy), style.TEXT if self.is_open else style.MUTED)

    def _far(self, width: int) -> Text:
        proxy = self.proxy
        if proxy is None:
            return Text()
        address = clean(backend_address(proxy.profile.url))
        if self.is_open:
            return Text(shorten(address, width), style.MUTED)
        return Text(shorten(self._onward(proxy), width), style.MUTED)

    def _onward(self, proxy: ProxyServer) -> str:
        """Where a shut proxy's requests would go."""
        address = clean(backend_address(proxy.profile.url))
        status = proxy.tunnel_status()
        return f"→ {clean(tunnel.far(status.via))} → {address}" if status else f"→ {address}"

    def _second(self, width: int) -> Text:
        proxy = self.proxy
        if proxy is None:
            return Text()
        if proxy.state is ProxyState.ERROR:
            fix = "press e to change it" if "port" in proxy.error else "space tries again"
            return Text(f"✕ {clean(proxy.error)} · {fix}", style.ROSE)
        if proxy.state is ProxyState.STOPPED:
            return Text("shut · space opens it", style.MUTED)
        return stats_line(proxy, width)

    def _third(self, width: int) -> Text:
        proxy = self.proxy
        if proxy is None:
            return Text()
        if proxy.error:  # open, but its rules cannot be read
            return Text(f"✕ refusing everything: {clean(proxy.error)} · press e", style.ROSE)
        if stuck := tunnel.trouble(proxy):
            return stuck
        return token_line(proxy, fix="l")

    def traffic(self, event: Event) -> None:
        exchange = event.exchange
        if exchange is None:
            return
        lane = self.query_one(Lane)
        if event.kind is EventKind.STARTED:
            # a refusal is over before anyone hears of it, so the verdict is already known
            lane.send(
                exchange.id,
                style.method_style(exchange.method),
                refused=exchange.verdict is not Verdict.FORWARDED,
            )
        else:
            lane.answer(exchange.id, style.status_style(exchange.status))

    def action_dig(self) -> None:
        self.prehole.dig(self.slug)

    def action_open_shut(self) -> None:
        toggle_open(self.prehole, self.slug)

    def action_sign_in(self) -> None:
        sign_in(self.prehole, self.slug)

    def action_connect(self) -> None:
        copy_env(self.prehole, self.slug)

    def action_read_only(self) -> None:
        toggle_read_only(self.prehole, self.slug)

    def action_duplicate(self) -> None:
        duplicate(self.prehole, self.slug)

    def action_edit(self) -> None:
        self.prehole.dig(self.slug, "settings")

    def action_share(self) -> None:
        share(self.prehole, self.slug)

    def action_tunnel(self) -> None:
        tunnel.poke(self.prehole, self.slug)

    def action_remove(self) -> None:
        remove(self.prehole, self.slug)


class BrokenCard(Card):
    """A profile file that does not load: what is wrong and where it is."""

    KEYS: ClassVar[Keys] = [("c", "copy path"), ("delete", "remove"), ("n", "new")]
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("c", "copy_path", "copy the file's path"),
        Binding("delete,backspace", "remove", "remove the file"),
    ]

    def __init__(self, broken: Broken) -> None:
        super().__init__()
        self.slug = broken.slug
        self.broken = broken

    def compose(self) -> ComposeResult:
        yield _Line(self._why, id="second")
        yield _Line(self._where, id="third")

    def set_broken(self, broken: Broken) -> None:
        if broken != self.broken:
            self.broken = broken
            for line in self.query(_Line):
                line.refresh()

    def title(self) -> tuple[Text, Text]:
        left = Text.assemble(
            (style.FAILED, style.ROSE), " ", (clean(self.slug), f"bold {style.TEXT}")
        )
        return left, Text("broken file", style.ROSE)

    def _why(self, width: int) -> Text:
        why = self.broken.error.replace(f"{self.broken.path}", "it").replace("\n", " ")
        why = why.removeprefix("it: ").removeprefix("it ")
        return Text(shorten(clean(why), width), style.ROSE)

    def _where(self, width: int) -> Text:
        return Text.assemble(
            ("fix ", style.MUTED), (shorten(clean(str(self.broken.path)), width - 4), style.TEXT)
        )

    def action_copy_path(self) -> None:
        self.prehole.copy(str(self.broken.path), "path")

    def action_remove(self) -> None:
        remove(self.prehole, self.slug)

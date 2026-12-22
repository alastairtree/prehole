"""One proxy, dug into: its lane on top, and tabs for what is under it."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, ClassVar

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.widget import Widget
from textual.widgets import Input, Select, Static, TabbedContent, TabPane, Tabs, TextArea
from textual.widgets._select import SelectOverlay

from prehole import style
from prehole.engine.events import Event, EventKind, Exchange, Verdict
from prehole.engine.server import ProxyServer, ProxyState
from prehole.tui import tunnel
from prehole.tui.base import DepthScreen, every, takes_space, there
from prehole.tui.card import (
    backend_address,
    local_address,
    remove,
    show_hop,
    sparkline,
    token_line,
)
from prehole.tui.connect import ConnectTab
from prehole.tui.lane import Lane
from prehole.tui.rules import RulesTab
from prehole.tui.settings import SettingsTab
from prehole.tui.signin_tab import SignInTab
from prehole.tui.stops import ARROWS, rows_of
from prehole.tui.toggle import Toggle
from prehole.tui.traffic import TrafficList, TrafficTab, clean

TABS = ("traffic", "connect", "signin", "rules", "settings")
_SPAN = 24  # seconds of activity in the sparkline


class Mouth(Vertical):
    """The proxy's card: where it listens, its lane, and how it is doing."""

    DEFAULT_CSS = f"""
    Mouth {{
        height: auto; border: round {style.RIM}; padding: 0 1; margin: 0;
        border-title-color: {style.TEXT}; border-title-style: bold;
    }}
    Mouth Horizontal {{ height: 1; }}
    Mouth #local {{ width: auto; padding-right: 1; color: {style.TEXT}; }}
    Mouth #remote {{ width: auto; max-width: 40%; padding-left: 1; text-wrap: nowrap;
        text-overflow: ellipsis; color: {style.MUTED}; }}
    Mouth #pulse {{ width: auto; }}
    Mouth #why {{ height: auto; display: none; }}
    Mouth #standing {{ width: 1fr; padding-left: 2; text-align: right; text-wrap: nowrap;
        text-overflow: ellipsis; }}
    """

    def __init__(self, slug: str, *, motion: bool) -> None:
        super().__init__()
        self.slug = slug
        self._motion = motion

    def compose(self) -> ComposeResult:
        with Horizontal():
            yield Static(id="local")
            yield Lane(motion=self._motion)
            yield Static(id="remote")
        with Horizontal():
            yield Static(id="pulse")
            yield Static(id="standing")
        yield Static(id="why")

    def show(self, proxy: ProxyServer) -> None:
        profile = proxy.profile
        running = proxy.state is ProxyState.RUNNING
        glyph, colour = {
            ProxyState.RUNNING: (style.RUNNING, style.AMBER),
            ProxyState.STOPPED: (style.OFF, style.MUTED),
            ProxyState.ERROR: (style.FAILED, style.ROSE),
        }[proxy.state]
        title = Text.assemble((f"{glyph} ", colour), clean(profile.name))
        if profile.policy.read_only:
            title.append(f"  {style.READ_ONLY} read-only", style.TEAL)
        self.border_title = Content.from_rich_text(title)
        lane = self.query_one(Lane)
        if lane.open != running:
            lane.set_open(running)
        show_hop(lane, proxy)
        self.query_one("#local", Static).update(Text(local_address(proxy)))
        self.query_one("#remote", Static).update(Text(clean(backend_address(profile.url))))
        pulse = sparkline(proxy.stats.per_second(_SPAN))
        latency = proxy.stats.latency.p50
        if latency is not None:
            pulse.append(f"  {style.human_ms(latency)}", style.MUTED)
        self.query_one("#pulse", Static).update(pulse)
        self.query_one("#standing", Static).update(self._standing(proxy))
        # the whole of what stops a tunnel, on as many lines as it takes
        stuck = tunnel.trouble(proxy) if proxy.state is ProxyState.RUNNING else None
        why = self.query_one("#why", Static)
        why.display = stuck is not None and not proxy.error
        why.update(stuck or "")

    def _standing(self, proxy: ProxyServer) -> Text:
        if proxy.state is ProxyState.ERROR or proxy.error:
            return Text(f"✕ {clean(proxy.error)}", style.ROSE)
        if proxy.state is ProxyState.STOPPED:
            return Text("○ shut", style.MUTED)
        if tunnel.trouble(proxy):
            return Text()  # said in full on the line below
        line = token_line(proxy)
        # the card's keys are the surface's: down here those things live under 3
        if "press " in line.plain:
            words = line.plain.replace("press e", "press 3").replace("press l to", "press 3, l to")
            return Text(words, line.style)
        return line


class Dig(DepthScreen):
    """A proxy: traffic, how to connect, its sign-in, its rules and its settings."""

    DEFAULT_CSS = """
    Dig TabbedContent { height: 1fr; }
    Dig Tabs { margin: 0 1; }
    Dig ContentSwitcher { height: 1fr; }
    Dig TabPane { height: 1fr; padding: 1 0 0 0; }
    Dig.short TabPane { padding: 0; }
    Dig.short TrafficTab #top { margin: 0; }
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("1", "tab('traffic')", "traffic"),
        Binding("2", "tab('connect')", "connect"),
        Binding("3", "tab('signin')", "backend credentials"),
        Binding("4", "tab('rules')", "rules"),
        Binding("5", "tab('settings')", "settings"),
        *ARROWS,
        Binding("space", "open_shut", "open or shut the proxy"),
        Binding("T", "tunnel", "try the tunnel again"),
        Binding("delete,backspace", "remove", "delete the proxy (asks first)"),
        Binding("escape", "climb", "climb up"),
    ]
    KEYS = [("←→", "tabs"), ("escape", "climb up")]
    AUTO_FOCUS = ""  # each tab says what has the focus

    def __init__(self, slug: str, tab: str = "traffic") -> None:
        super().__init__()
        self.slug = slug
        self.first_tab = tab if tab in TABS else "traffic"
        self._gone = False
        self.deleted_here = False

    @property
    def proxy(self) -> ProxyServer | None:
        return self.prehole.supervisor.proxies.get(self.slug)

    @property
    def crumb(self) -> str:
        proxy = self.proxy
        return clean(proxy.profile.name) if proxy else self.slug

    def body(self) -> Iterable[Widget]:
        yield Mouth(self.slug, motion=self.prehole.motion)
        proxy = self.proxy
        signs = proxy is None or proxy.profile.oauth is not None
        third = "backend sign-in" if signs else "backend credentials"
        labels = ("traffic", "connect", third, "rules", "settings")
        panes = (TrafficTab, ConnectTab, SignInTab, RulesTab, SettingsTab)
        with TabbedContent(initial=self.first_tab):
            for number, (name, label, pane) in enumerate(zip(TABS, labels, panes, strict=True), 1):
                title = f"[{style.AMBER}]{number}[/] {label}"
                with TabPane(title, id=name):
                    yield pane(self.slug)

    def on_mount(self) -> None:
        if self.proxy is None:
            self.call_after_refresh(self._fall_out)
            return
        for tabs in self.query(Tabs):  # none, if it was left already
            tabs.can_focus = False  # the page itself stands for them
        self._show()
        every(self, 1, self._show)
        self.call_after_refresh(self._focus_tab)
        self.prehole.found("dig")
        self.refresh_keys()

    def on_resize(self) -> None:
        self.set_class(self.size.height < 30, "short")

    def _show(self) -> None:
        # a screen popped while it was being built has only some of its parts
        if (proxy := self.proxy) and there(self, Lane):
            self.query_one(Mouth).show(proxy)

    def _fall_out(self) -> None:
        """Climb to the surface, with any dialog above, once the proxy is no more."""
        stack = self.app.screen_stack
        if self not in stack:
            return
        if not self.deleted_here:
            self.notify("that proxy was deleted elsewhere", timeout=4)
        for _ in range(len(stack) - stack.index(self)):
            self.app.pop_screen()

    # -- tabs

    @property
    def tab(self) -> str:
        return self.query_one(TabbedContent).active

    def _pane(self) -> Any:
        return self.query_one(f"#{self.tab}", TabPane).children[0]

    def _focus_tab(self) -> None:
        if not there(self, "TabPane > *"):
            return
        pane = self._pane()
        if self.focused is None or pane not in self.focused.ancestors_with_self:
            self.set_focus(pane.primary())  # else someone was quicker
        self.refresh_keys()

    def refresh_keys(self) -> None:
        super().refresh_keys()
        self.light()

    def light(self) -> None:
        """Light the tab while the page as a whole has the focus, and not something on it."""
        if there(self, "TabPane > *"):
            self.set_class(self._on_page(self.focused), "at-tabs")

    def _on_page(self, focused: Widget | None) -> bool:
        if isinstance(focused, TrafficList):
            return not focused.shown  # nothing on it to be on
        return focused is None or focused is self._pane()

    def action_step(self, by: int) -> None:
        """Up or down a line of what can have the focus; over the top is the page again."""
        pane, focused = self._pane(), self.focused
        rows = rows_of(pane, self.focus_chain)
        at = next((i for i, row in enumerate(rows) if focused in row), -1)
        to = at + by
        if 0 <= to < len(rows):
            column = rows[at].index(focused) if at >= 0 and focused is not None else 0
            self.set_focus(rows[to][min(column, len(rows[to]) - 1)])
        elif to < 0 and pane.can_focus:
            self.set_focus(pane)
            pane.scroll_home(animate=False)
        elif to >= len(rows):
            pane.scroll_end(animate=False)

    def action_across(self, by: int) -> None:
        """To what is beside the focus, or else to the next tab."""
        pane, focused = self._pane(), self.focused
        row = next((r for r in rows_of(pane, self.focus_chain) if focused in r), [])
        if len(row) > 1 and focused is not None:
            self.set_focus(row[max(0, min(len(row) - 1, row.index(focused) + by))])
        elif not takes_space(focused):  # those are too easily left by mistake
            to = TABS.index(self.tab) + by
            if 0 <= to < len(TABS):
                self.action_tab(TABS[to])

    def action_remove(self) -> None:
        if isinstance(self.focused, SelectOverlay):
            return  # an open list closes before anything else happens
        remove(self.prehole, self.slug)

    def action_tab(self, name: str) -> None:
        self.set_focus(None)
        self.query_one(TabbedContent).active = name
        self.call_after_refresh(self._focus_tab)

    def on_tabbed_content_tab_activated(self) -> None:
        if not there(self, "TabPane > *"):
            return
        pane = self._pane()
        if refresh := getattr(pane, "refresh_view", None):
            refresh()
        self.call_after_refresh(self._focus_tab)

    def action_tunnel(self) -> None:
        tunnel.poke(self.prehole, self.slug)

    def action_climb(self) -> None:
        focused = self.focused
        field = isinstance(focused, Input | TextArea | Select | Toggle)
        if field and self.tab != "traffic" and focused is not self._pane().primary():
            self.set_focus(self._pane().primary())
            self.refresh_keys()
            return
        if self.tab == "traffic" and self.query_one(TrafficTab).back():
            return
        super().action_climb()

    # -- what happens

    def traffic(self, events: list[Event]) -> None:
        if not there(self, Lane) or not there(self, "SettingsTab Field"):
            return  # not built yet, or being taken down
        lane = self.query_one(Lane)
        arrived: dict[int, Exchange] = {}
        changed = False
        for event in events:
            if event.profile != self.slug:
                continue
            exchange = event.exchange
            if exchange is None:
                changed = True
                continue
            arrived[exchange.id] = exchange
            if event.kind is EventKind.STARTED:
                colour = style.method_style(exchange.method)
                lane.send(exchange.id, colour, refused=exchange.verdict is Verdict.DENIED)
            elif event.kind is EventKind.RESPONDED:
                lane.answer(exchange.id, style.status_style(exchange.status))
        if arrived:
            self.query_one(TrafficTab).arrived(list(arrived.values()))
            self.light()
        if changed:
            if self.proxy is None:
                if not self._gone:
                    self._gone = True
                    self.call_after_refresh(self._fall_out)
                return
            self._show()
            self.refresh_keys()  # open or shut
            # the others are refreshed when they are opened
            if refresh := getattr(self._pane(), "refresh_view", None):
                refresh()

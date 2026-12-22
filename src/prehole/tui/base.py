"""What every screen shares: the depth bar, the key bar, and how traffic reaches a screen."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, ClassVar, cast

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.message_pump import MessagePump
from textual.reactive import reactive
from textual.screen import Screen
from textual.timer import Timer
from textual.widget import Widget
from textual.widgets import Input, TextArea

from prehole.engine.events import Event
from prehole.engine.server import ProxyState
from prehole.style import AMBER, MUTED, RIM, TEXT

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp

Keys = list[tuple[str, str]]  # [("enter", "dig in"), ...] as shown in the key bar


class DepthBar(Widget):
    """`◉ prehole   surface ▸ Prefect ▸ #1042            3 open · 1 shut   ▽ 2 deep`"""

    DEFAULT_CSS = "DepthBar { dock: top; height: 1; padding: 0 1; }"

    tick = reactive(0)

    def render(self) -> Text:
        app = cast("PreholeApp", self.app)
        crumbs = [s.crumb for s in app.screen_stack if isinstance(s, DepthScreen) and s.crumb]
        depth = len(crumbs) - 1
        left = Text.assemble(("◉ ", AMBER), ("prehole", f"bold {TEXT}"), "   ")
        for i, crumb in enumerate(crumbs):
            if i:
                left.append(" ▸ ", RIM)
            left.append(crumb, TEXT if i == len(crumbs) - 1 else MUTED)
        proxies = app.supervisor.proxies.values()
        up = sum(p.state is ProxyState.RUNNING for p in proxies)
        right = Text.assemble((f"{up} open", TEXT if up else MUTED))
        if len(proxies) > up:
            right.append(f" · {len(proxies) - up} shut", MUTED)
        right.append("   ▽ surface" if depth <= 0 else f"   ▽ {depth} deep", AMBER)
        room = self.size.width - right.cell_len
        if room < 12:
            return left
        left.truncate(room - 1, overflow="ellipsis")
        left.append(" " * (room - left.cell_len))
        return left.append_text(right)


class KeyBar(Widget):
    """The few keys that matter for what is focused. Clicking one presses it."""

    DEFAULT_CSS = "KeyBar { dock: bottom; height: 1; padding: 0 1; }"

    keys: reactive[tuple[tuple[str, str], ...]] = reactive(())

    LABELS: ClassVar[dict[str, str]] = {
        "question_mark": "?",
        "escape": "esc",
        "slash": "/",
        "delete": "del",
    }
    ARROWS: ClassVar[dict[str, str]] = {"↑": "up", "↓": "down"}
    RANGES: ClassVar[set[str]] = {"1-5"}  # several keys, so no one thing a click could do

    def render(self) -> Text:
        out = Text(no_wrap=True, overflow="ellipsis")
        self._spans: list[tuple[range, str]] = []
        words = [(self.LABELS.get(key, key), does, key) for key, does in self.keys]
        roomy = sum(len(label) + len(does) + 4 for label, does, _ in words) - 3
        gap = "   " if roomy <= self.content_size.width else "  "
        for label, does, key in words:
            start = out.cell_len
            out.append(label, MUTED if key in self.RANGES else f"bold {AMBER}")
            out.append(f" {does}", MUTED)
            if key == "↑↓":  # each arrow is its own button; the word after them goes down
                self._spans += [
                    (range(start + i, start + i + 1), self.ARROWS[a]) for i, a in enumerate(key)
                ]
                self._spans.append((range(start + len(key), out.cell_len), "down"))
            elif key not in self.RANGES:
                self._spans.append((range(start, out.cell_len), key))
            out.append(gap)
        return out

    def on_click(self, event: events.Click) -> None:
        # not Textual's @click links: those repaint the words in one link colour, underlined
        offset = event.get_content_offset(self)
        for span, key in self._spans:
            if offset is not None and offset.x in span:
                self.app.simulate_key(key)


def every(node: MessagePump, seconds: float, callback: Callable[[], object]) -> Timer:
    """Call back regularly, except while the app closes, when a widget may outlive its children."""

    def tick() -> None:
        if node.app.is_running:
            callback()

    return node.set_interval(seconds, tick)


class DepthScreen(Screen[None]):
    """A level of the dig. Subclasses implement `body()`, and `traffic()` if they show any."""

    BINDINGS = [("escape", "climb", "climb up")]
    KEYS: ClassVar[Keys] = []

    @property
    def crumb(self) -> str:
        """This level's name in the depth bar."""
        return ""

    @property
    def prehole(self) -> PreholeApp:
        return cast("PreholeApp", self.app)

    def compose(self) -> ComposeResult:
        yield DepthBar()
        yield from self.body()
        yield KeyBar()

    def body(self) -> Iterable[Widget]:
        return ()

    def traffic(self, events: list[Event]) -> None:
        """Bus events since the last call, oldest first, at most 15 times a second."""

    def on_mount(self) -> None:
        self.refresh_keys()

    def on_screen_resume(self) -> None:
        self.refresh_keys()
        self.refresh_bar()

    def on_descendant_focus(self) -> None:
        self.refresh_keys()

    def on_descendant_blur(self) -> None:
        self.call_after_refresh(self.refresh_keys)

    def keys_now(self) -> Keys:
        """Keys to show. A focused widget (or its parents) with KEYS of its own wins."""
        node = self.focused
        while node is not None and node is not self:
            own = getattr(node, "KEYS", None)
            if own:
                return list(own)
            node = cast("Widget | None", node.parent)
        return list(self.KEYS)

    def refresh_keys(self) -> None:
        # in a text field `?` is typed, so it is not offered
        typing = isinstance(self.focused, Input | TextArea)
        more = () if typing else (("question_mark", "more"),)
        for bar in self.query(KeyBar):
            bar.keys = (*self.keys_now(), *more)

    def refresh_bar(self) -> None:
        for bar in self.query(DepthBar):
            bar.tick += 1

    def action_climb(self) -> None:
        if len(self.app.screen_stack) > 2:  # the blank default screen, then the surface
            self.app.pop_screen()

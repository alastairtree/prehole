"""What every screen shares: the depth bar, the key bar, and how traffic reaches a screen."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, ClassVar, cast

from rich.cells import cell_len
from rich.text import Text
from textual import events, on
from textual.app import ComposeResult
from textual.css.query import NoMatches
from textual.dom import DOMNode
from textual.message_pump import MessagePump
from textual.reactive import reactive
from textual.screen import Screen
from textual.timer import Timer
from textual.widget import Widget
from textual.widgets import Input, Select, TextArea
from textual.widgets._select import SelectOverlay

from prehole.engine.events import Event
from prehole.engine.server import ProxyState
from prehole.style import AMBER, MUTED, RIM, TEXT

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp

Keys = list[tuple[str, str]]  # [("enter", "dig in"), ...] as shown in the key bar
ROOMY = 30  # rows


class DepthBar(Widget):
    """`◉ prehole   surface ▸ Prefect ▸ #1042       3 open · 1 shut   ▽ 2 levels deep`

    The names are a way back up (there is nothing to name on the surface), and the level indicator
    opens a picture of where you are.
    """

    DEFAULT_CSS = "DepthBar { dock: top; height: 1; padding: 0 1; }"

    tick = reactive(0)
    hovered: reactive[int | None] = reactive(None)  # which clickable thing is under the mouse

    def __init__(self) -> None:
        super().__init__()
        # where each clickable thing was drawn, and the screen it leads to (None: where am I)
        self.spots: list[tuple[range, Screen | None]] = []

    def render(self) -> Text:
        app = cast("PreholeApp", self.app)
        levels = [s for s in app.screen_stack if isinstance(s, DepthScreen) and s.crumb]
        depth = max(0, len(levels) - 1)
        proxies = app.supervisor.proxies.values()
        up = sum(p.state is ProxyState.RUNNING for p in proxies)
        counts = Text.assemble((f"{up} open", TEXT if up else MUTED))
        if len(proxies) > up:
            counts.append(f" · {len(proxies) - up} shut", MUTED)
        word = "surface level" if not depth else f"{depth} level{'s' * (depth > 1)} deep"
        level = f"▽ {word}"

        left = Text.assemble(("◉ ", AMBER), ("prehole", f"bold {TEXT}"))
        # (first cell, after the last, first character, after the last, where it goes)
        spots: list[tuple[int, int, int, int, Screen | None]] = []
        if depth:
            spots.append((0, left.cell_len, 0, len(left), levels[0]))
            left.append("   ")
            for i, screen in enumerate(levels):
                if i:
                    left.append(" ▸ ", MUTED)
                start, char = left.cell_len, len(left)
                left.append(screen.crumb, f"bold {TEXT}" if screen is levels[-1] else MUTED)
                if screen is not levels[-1]:
                    spots.append((start, left.cell_len, char, len(left), screen))

        width = self.content_size.width
        right = Text.assemble(counts, "   ", (level, AMBER))
        if left.cell_len + 1 + right.cell_len > width:
            right = Text(level, AMBER)  # the names matter more than the counts
        room = width - right.cell_len
        if room < 12:
            right, room = Text(), width
        left.truncate(max(0, room - 1), overflow="ellipsis")
        spots = [spot for spot in spots if spot[1] <= left.cell_len]
        left.append(" " * (room - left.cell_len))
        if right.plain:
            start, char = room + right.cell_len - cell_len(level), len(left)
            char += len(right) - len(level)
            spots.append((start, width, char, char + len(level), None))
        left.append_text(right)
        self.spots = [(range(a, b), screen) for a, b, _, _, screen in spots]
        if self.hovered is not None and self.hovered < len(spots):
            _, _, first, last, _ = spots[self.hovered]
            left.stylize(f"{TEXT} on {RIM}", first, last)
        return left

    def _spot_at(self, event: events.MouseEvent) -> int | None:
        offset = event.get_content_offset(self)
        if offset is None:
            return None
        return next((i for i, (span, _) in enumerate(self.spots) if offset.x in span), None)

    def on_mouse_move(self, event: events.MouseMove) -> None:
        self.hovered = self._spot_at(event)

    def on_leave(self) -> None:
        self.hovered = None

    def on_click(self, event: events.Click) -> None:
        spot = self._spot_at(event)
        if spot is None:
            return
        app = cast("PreholeApp", self.app)
        screen = self.spots[spot][1]
        self.hovered = None
        if screen is None:
            app.action_where_am_i()
        else:
            app.climb_to(screen)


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
    ARROWS: ClassVar[dict[str, str]] = {"↑": "up", "↓": "down", "←": "left", "→": "right"}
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
            if key in ("↑↓", "←→"):  # each arrow is its own button; the word is the second's
                self._spans += [
                    (range(start + i, start + i + 1), self.ARROWS[a]) for i, a in enumerate(key)
                ]
                self._spans.append((range(start + len(key), out.cell_len), self.ARROWS[key[1]]))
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


def there(node: DOMNode, selector: str | type[Widget]) -> bool:
    """Whether a node has such a part yet, or still: `query` would go through all of the screen."""
    try:
        node.query_one(selector)
    except NoMatches:
        return False
    return True


def takes_space(widget: Widget | None) -> bool:
    """Whether space is typed into it, or flips or opens it."""
    from prehole.tui.toggle import Toggle

    return isinstance(widget, Input | TextArea | Select | SelectOverlay | Toggle)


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

    @on(events.Resize)
    def _breathe(self) -> None:
        # a line of air under the header, where there is one to spare
        self.set_class(self.size.height >= ROOMY, "roomy")

    def on_screen_resume(self) -> None:
        self.refresh_keys()
        self.refresh_bar()

    def on_descendant_focus(self) -> None:
        self.refresh_keys()

    def on_descendant_blur(self) -> None:
        self.call_after_refresh(self.refresh_keys)

    def keys_now(self) -> Keys:
        """Keys to show, and before the way up the one that opens or shuts the proxy, if any."""
        keys = self._keys_of_focus()
        proxy = self.prehole.supervisor.proxies.get(getattr(self, "slug", ""))
        if proxy is None or any(key == "space" for key, _ in keys) or takes_space(self.focused):
            return keys
        up = next((i for i, (key, _) in enumerate(keys) if key == "escape"), len(keys))
        door = "shut" if proxy.state is ProxyState.RUNNING else "open"
        return [*keys[:up], ("space", door), *keys[up:]]

    def action_open_shut(self) -> None:
        from prehole.tui.card import toggle_open

        if slug := getattr(self, "slug", ""):
            toggle_open(self.prehole, slug)

    def _keys_of_focus(self) -> Keys:
        """A focused widget (or its parents) with KEYS of its own wins."""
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
        for bar in self.query_children(KeyBar):
            bar.keys = (*self.keys_now(), *more)

    def refresh_bar(self) -> None:
        for bar in self.query_children(DepthBar):
            bar.tick += 1

    def action_climb(self) -> None:
        stack = self.app.screen_stack
        if len(stack) <= 2:  # the blank default screen, then the surface
            return
        if self.query("TabPane") or hasattr(self, "save_pending"):
            self.prehole.climb_to(stack[-2])  # which asks first, if something would be lost
        else:
            self.app.pop_screen()

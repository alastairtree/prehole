"""The traffic table: live exchanges, or a day from the access log."""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Iterable
from datetime import date, datetime
from typing import TYPE_CHECKING, ClassVar, cast

from rich.style import Style
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.cache import LRUCache
from textual.containers import Horizontal, Vertical
from textual.geometry import Size
from textual.message import Message
from textual.reactive import reactive
from textual.screen import ModalScreen
from textual.scroll_view import ScrollView
from textual.strip import Strip
from textual.widget import Widget
from textual.widgets import Input, OptionList, Static
from textual.widgets.option_list import Option

from prehole import style
from prehole.engine.events import Exchange, Verdict
from prehole.engine.policy import METHODS
from prehole.logs import reader
from prehole.logs.access import AccessEntry
from prehole.tui.base import every
from prehole.tui.toggle import flat

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp
    from prehole.tui.base import DepthScreen, Keys

Source = Exchange | AccessEntry
CAP = 1000
_EVERY = 0.2  # seconds between redraws of the live table, however fast requests come
_CLASS = re.compile(r"[1-5]xx")


def clean(text: str, keep: str = "") -> str:
    """Untrusted text made safe to draw: no control, escape or direction characters."""
    if text.isprintable():
        return text
    return "".join(c if c.isprintable() or c in keep else "·" for c in text)


def status_of(item: Source) -> int | None:
    return item.status


def duration_of(item: Source) -> float | None:
    return item.duration_ms


def refused(item: Source) -> bool:
    return item.verdict == Verdict.DENIED


def rule_of(item: Exchange) -> str:
    """The rule that refused it, from the reply prehole gave."""
    try:
        rule = json.loads(bytes(item.response_body.data)).get("rule", "")
    except (ValueError, AttributeError, RecursionError):
        return ""
    return "read-only" if rule == "read_only" else str(rule)


def note_of(item: Source) -> tuple[str, str]:
    """What is worth saying about a row, and in which colour."""
    if refused(item):
        rule = rule_of(item) if isinstance(item, Exchange) else ""
        return f"⊘ {rule or 'refused'}", style.ROSE
    if item.verdict == Verdict.UNAUTHORIZED:
        return "wrong local credentials", style.GOLD
    if item.verdict == Verdict.SIGN_IN:
        return "sign-in needed", style.GOLD
    if not isinstance(item, Exchange):
        return ("backend failed", style.ROSE) if item.verdict == Verdict.ERROR else ("", "")
    if item.method == "WS":
        # "in" is from the client, "out" is to it
        counts = f"↑{item.messages_in} ↓{item.messages_out}"
        return counts + ("" if item.done else " live"), style.AMBER
    if item.verdict == Verdict.ERROR or (item.note and (item.status or 0) >= 500):
        # the column is narrow: say what broke before which machine
        if item.note.startswith("the ssh tunnel to "):
            why = item.note.partition(": ")[2]
            return (f"tunnel down: {why}" if why else "tunnel broke"), style.ROSE
        return item.note or "backend failed", style.ROSE
    if item.note:
        return item.note, style.MUTED
    if item.retried:
        return "retried with a new token", style.MUTED
    return "", ""


def matches(item: Source, words: Iterable[str]) -> bool:
    """Every word must hold: a method, 2xx..5xx, a status, refused, error, slow, ws or a path."""
    status = status_of(item)
    for word in words:
        lower = word.lower()
        if lower.upper() in METHODS:
            ok = item.method == lower.upper()
        elif _CLASS.fullmatch(lower):
            ok = status is not None and status // 100 == int(lower[0])
        elif len(lower) == 3 and lower.isdigit():
            ok = status == int(lower)
        elif lower == "refused":
            ok = refused(item)
        elif lower == "error":
            ok = item.verdict == Verdict.ERROR or (status or 0) >= 400
        elif lower == "slow":
            ok = (duration_of(item) or 0) > 1000 and item.method != "WS"
        else:
            ok = lower in item.target.partition("?")[0].lower()
        if not ok:
            return False
    return True


MIN_NOTE = 12  # the notes column grows to the longest note seen; until then paths get the room


class Columns:
    """How wide each column is at a given width."""

    def __init__(self, width: int, note: int = 32) -> None:
        self.time, self.method, self.status, self.ms = 8, 6, 4, 6
        self.size = 7 if width >= 92 else 0
        self.note = min(32, width * 28 // 100, note) if width >= 64 else 0
        used = self.time + self.method + self.status + self.ms + self.size + self.note
        gaps = 4 + bool(self.size) + bool(self.note)
        self.path = max(8, width - used - gaps * 2 - 2)

    def line(self, *cells: tuple[str | Text, str]) -> Text:
        """Lay out time, method, path, status, ms, size, note."""
        widths = (self.time, self.method, self.path, self.status, self.ms, self.size, self.note)
        out = Text(" ", no_wrap=True, end="")
        for i, ((value, colour), width) in enumerate(zip(cells, widths, strict=True)):
            if not width:
                continue
            cell = Text(value) if isinstance(value, str) else value.copy()
            cell.stylize_before(colour)
            cell.truncate(width, overflow="ellipsis")
            pad = width - cell.cell_len
            if i in (4, 5):
                out.append(" " * pad).append_text(cell)
            else:
                out.append_text(cell).append(" " * pad)
            out.append("  ")
        return out

    def heading(self) -> Text:
        names = ("time", "method", "path", "code", "took", "size", "")
        return self.line(*((n, style.MUTED) for n in names))


def row(item: Source, columns: Columns) -> Text:
    started = (
        datetime.fromtimestamp(item.started_at) if isinstance(item, Exchange) else item.time
    ).strftime("%H:%M:%S")
    path, mark, query = item.target.partition("?")
    target = Text(clean(path), style.TEXT)
    if mark:
        target.append("?" + clean(query), style.MUTED)
    status = status_of(item)
    if refused(item):
        code, code_style = "⊘", f"bold {style.ROSE}"
    elif status is None:
        running = isinstance(item, Exchange) and not item.done
        code, code_style = "···" if running else "—", style.MUTED
    else:
        code, code_style = str(status), style.status_style(status)
    took = duration_of(item)
    ms = "…" if took is None else style.human_ms(took)
    size = item.response_body.size if isinstance(item, Exchange) else item.size
    note, note_style = note_of(item)
    return columns.line(
        (started, style.MUTED),
        (clean(item.method), style.method_style(item.method)),
        (target, ""),
        (code, code_style),
        (ms, style.GOLD if (took or 0) > 1000 and item.method != "WS" else style.MUTED),
        (style.human_bytes(size), style.MUTED),
        (clean(note), note_style or style.MUTED),
    )


def key_of(item: Source) -> int:
    return item.id if isinstance(item, Exchange) else id(item)


def state_of(item: Source) -> tuple[object, ...]:
    """What can still change about how a row looks."""
    if not isinstance(item, Exchange):
        return ()
    return (
        item.status,
        item.done,
        item.duration_ms,
        item.response_body.size,
        item.verdict,
        item.note,
        item.retried,
        item.messages_in,
        item.messages_out,
    )


class TrafficList(ScrollView, can_focus=True):
    """Rows of traffic, newest at the bottom; draws only what is on screen."""

    DEFAULT_CSS = "TrafficList { height: 1fr; scrollbar-size-vertical: 1; }"
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("up,k", "move(-1)", "up", show=False),
        Binding("down,j", "move(1)", "down", show=False),
        Binding("pageup", "page(-1)", "page up", show=False),
        Binding("pagedown", "page(1)", "page down", show=False),
        Binding("home", "to(0)", "first", show=False),
        Binding("end", "to(-1)", "last", show=False),
        Binding("enter", "open", "look inside", show=False),
        Binding("left", "screen.across(-1)", "tab to the left", show=False),
        Binding("right", "screen.across(1)", "tab to the right", show=False),
    ]

    class Opened(Message):
        def __init__(self, item: Source) -> None:
            super().__init__()
            self.item = item

    def __init__(self, *, id: str | None = None) -> None:
        super().__init__(id=id)
        self.items: list[Source] = []
        self.shown: list[Source] = []
        self.words: list[str] = []
        self.cursor = 0
        self.follow = True
        self.empty = Text("")
        self.note_width = MIN_NOTE
        self.KEYS: Keys = []
        self._keys: set[int] = set()
        self._shown_keys: set[int] = set()
        self._strips: LRUCache[tuple[object, ...], Strip] = LRUCache(256)

    # -- contents

    def add(self, batch: Iterable[Source]) -> None:
        """Take in new items; known ones are only redrawn, as they update in place."""
        current, before, top = self.current, self.cursor, self.scroll_offset.y
        fresh: list[Source] = []
        moved = False  # an update took a known item into or out of the filter
        for item in batch:
            key = key_of(item)
            if key not in self._keys:
                self._keys.add(key)
                fresh.append(item)
            elif self.words and matches(item, self.words) != (key in self._shown_keys):
                moved = True
        self.items += fresh
        gone = {key_of(item) for item in self.items[:-CAP]}
        self._keys -= gone
        del self.items[:-CAP]
        if moved:
            self._match()
        else:
            added = [i for i in fresh if not self.words or matches(i, self.words)]
            self.shown += added
            self._shown_keys.update(map(key_of, added))
            # the oldest go first, and what is shown is in the same order
            drop = 0
            while drop < len(self.shown) and key_of(self.shown[drop]) in gone:
                drop += 1
            del self.shown[:drop]
            self._shown_keys -= gone
        self._settle(current, before, top)

    def load(self, items: Iterable[Source]) -> None:
        self.items, self.shown, self._keys, self._shown_keys = [], [], set(), set()
        self._strips.clear()  # entries from a log are known by identity, which can come again
        self.cursor, self.follow = 0, True
        self.add(items)

    def filter(self, words: list[str]) -> None:
        current, before, top = self.current, self.cursor, self.scroll_offset.y
        self.words = words
        self._match()
        self._settle(current, before, top)

    @property
    def current(self) -> Source | None:
        return self.shown[self.cursor] if 0 <= self.cursor < len(self.shown) else None

    def _match(self) -> None:
        words = self.words
        self.shown = [i for i in self.items if matches(i, words)] if words else list(self.items)
        self._shown_keys = set(map(key_of, self.shown))

    def _settle(self, current: Source | None, before: int, top: int) -> None:
        """Fit the view to what is shown, keeping the cursor on the row the person put it on."""
        longest = max([self.note_width, *(len(note_of(i)[0]) for i in self.shown[-60:])])
        if longest != self.note_width:
            self.note_width = longest
            for heading in self.screen.query(Heading):
                heading.note = longest
        self.virtual_size = Size(0, len(self.shown))
        last = max(0, len(self.shown) - 1)
        if self.follow:
            self.cursor = last
            self.scroll_to(y=self._bottom(), animate=False, immediate=True, force=True)
        else:
            key = None if current is None else key_of(current)
            found = next((n for n, i in enumerate(self.shown) if key_of(i) == key), None)
            self.cursor = min(before, last) if found is None else found
            moved = 0 if found is None else found - before
            self.scroll_to(y=max(0, top + moved), animate=False, immediate=True, force=True)
        self.refresh()

    def _bottom(self) -> int:
        return max(0, len(self.shown) - self.scrollable_content_region.height)

    # -- moving

    def _goto(self, index: int) -> None:
        if not self.shown:
            return
        self.cursor = max(0, min(len(self.shown) - 1, index))
        self.follow = self.cursor == len(self.shown) - 1
        height = self.scrollable_content_region.height
        top = self.scroll_offset.y
        if self.cursor < top:
            top = self.cursor
        elif self.cursor >= top + height:
            top = self.cursor - height + 1
        self.scroll_to(y=top, animate=False, immediate=True, force=True)
        self.refresh()

    def action_move(self, by: int) -> None:
        self._goto(self.cursor + by)

    def action_page(self, by: int) -> None:
        self._goto(self.cursor + by * max(1, self.scrollable_content_region.height - 1))

    def action_to(self, where: int) -> None:
        self._goto(len(self.shown) - 1 if where < 0 else where)

    def follow_again(self) -> None:
        current, before, top = self.current, self.cursor, self.scroll_offset.y
        self.follow = True
        self._settle(current, before, top)

    def action_open(self) -> None:
        if (item := self.current) is not None:
            self.post_message(self.Opened(item))

    def on_click(self, event: events.Click) -> None:
        index = event.y + self.scroll_offset.y
        if 0 <= index < len(self.shown):
            again = index == self.cursor and not self.follow
            self._goto(index)
            self.follow = False
            if again:
                self.action_open()

    def on_mouse_scroll_up(self) -> None:
        self.follow = False

    def on_resize(self) -> None:
        if self.follow:
            self.scroll_to(y=self._bottom(), animate=False, immediate=True, force=True)

    def on_focus(self) -> None:
        self.refresh()

    def on_blur(self) -> None:
        self.refresh()

    # -- drawing

    def render_line(self, y: int) -> Strip:
        width = self.scrollable_content_region.width
        base = self.rich_style
        index = y + self.scroll_offset.y
        if not self.shown:
            text = self.empty.split("\n")
            line = y - max(0, (self.scrollable_content_region.height - len(text)) // 2)
            if not 0 <= line < len(text):
                return Strip.blank(width, base)
            out = text[line].copy()
            out.truncate(width, overflow="ellipsis")
            out.pad_left(max(0, (width - out.cell_len) // 2))
        elif index < len(self.shown):
            return self._row(self.shown[index], width, index == self.cursor, base)
        else:
            return Strip.blank(width, base)
        strip = Strip(list(out.render(self.app.console)))
        return strip.adjust_cell_length(width, Style()).apply_style(base)

    def _row(self, item: Source, width: int, at_cursor: bool, base: Style) -> Strip:
        marked = (at_cursor, at_cursor and self.has_focus)
        key = (key_of(item), state_of(item), width, self.note_width, marked, base)
        if (cached := self._strips.get(key)) is not None:
            return cached
        out = row(item, Columns(width, self.note_width))
        if at_cursor:
            out.pad_right(max(0, width - out.cell_len))
            out.stylize(Style(bgcolor=style.RIM if self.has_focus else style.PANEL))
            if self.has_focus:
                edge = Text("▌", Style(color=style.AMBER, bgcolor=style.RIM), end="")
                out = edge + out[1:]
        strip = Strip(list(out.render(self.app.console)))
        strip = strip.adjust_cell_length(width, Style()).apply_style(base)
        self._strips[key] = strip
        return strip


class Heading(Widget):
    """The column names, lined up with the rows."""

    DEFAULT_CSS = f"Heading {{ height: 1; border-bottom: none; color: {style.MUTED}; }}"

    note = reactive(MIN_NOTE)

    def render(self) -> Text:
        return Columns(max(0, self.size.width - 1), self.note).heading()


def clear_warning(name: str, found: reader.Summary) -> str:
    """Exactly what clearing is about to take away."""
    if not found.files or found.oldest is None:
        return f"{name} has no log files. This empties the list and starts the counters again."
    oldest = f"{found.oldest.day} {found.oldest:%B}"
    if found.oldest.year != date.today().year:
        oldest += f" {found.oldest.year}"
    files = "1 file" if found.files == 1 else f"{found.files} files"
    return (
        f"Deletes every log and full capture of {name}, {files}, "
        f"{style.human_bytes(found.bytes)}, back to {oldest}. The counters start again.\n"
        "This cannot be undone."
    )


class Days(ModalScreen[date | str | None]):
    """Pick a day from the logs."""

    DEFAULT_CSS = f"""
    Days {{ align: center middle; background: {style.BG} 70%; }}
    Days OptionList {{
        width: 40; height: auto; max-height: 16; padding: 0 1;
        background: {style.PANEL}; border: round {style.AMBER};
        border-title-color: {style.TEXT}; border-title-style: bold;
    }}
    Days OptionList:focus {{ border: round {style.AMBER}; background-tint: 0%; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [Binding("escape,h", "dismiss(None)", "close")]

    def __init__(self, days: list[date]) -> None:
        super().__init__()
        self.days = days

    def compose(self) -> ComposeResult:
        today = date.today()
        live = Text.assemble(("● ", style.TEAL), "live")
        options = [Option(live, id="live")]
        for day in self.days:
            age = (today - day).days
            ago = "today" if age == 0 else "yesterday" if age == 1 else f"{age} days ago"
            label = Text(f"{day:%a %d %b %Y}".lower()).append(f"   {ago}", style.MUTED)
            options.append(Option(label, id=day.isoformat()))
        picker = OptionList(*options)
        picker.border_title = " which day "
        yield picker

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        value = event.option.id or "live"
        self.dismiss("live" if value == "live" else date.fromisoformat(value))


class ClearLink(Static):
    """`clear X` beside the summary: what the key does, where the eye and the mouse find it."""

    DEFAULT_CSS = f"""
    ClearLink {{ width: auto; height: 1; padding: 0 1; color: {style.MUTED}; }}
    ClearLink:hover {{ background: {style.RIM}; color: {style.TEXT}; }}
    """

    def __init__(self) -> None:
        super().__init__(Text.assemble(("clear", "underline"), " X"))

    def on_click(self) -> None:
        self.query_ancestor(TrafficTab).action_clear()


class TrafficTab(Vertical):
    """The summary line, the filter and the list of one proxy's traffic."""

    DEFAULT_CSS = """
    TrafficTab { height: 1fr; }
    TrafficTab #top { height: 1; margin-bottom: 1; }
    TrafficTab #summary {
        width: 1fr; height: 1; padding: 0 1; text-wrap: nowrap; text-overflow: ellipsis;
    }
    TrafficTab Input { display: none; margin: 0 1 1 1; }
    TrafficTab.filtering Input { display: block; }
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("slash", "filter", "filter"),
        Binding("h", "history", "another day"),
        Binding("f", "follow", "follow the newest"),
        Binding("X", "clear", "clear the logs"),
        Binding("escape", "back", "back", show=False),
    ]
    LIVE_KEYS: ClassVar[Keys] = [
        ("enter", "look"),
        ("slash", "filter"),
        ("h", "history"),
        ("f", "follow"),
        ("escape", "up"),
    ]
    DAY_KEYS: ClassVar[Keys] = [
        ("enter", "look"),
        ("slash", "filter"),
        ("h", "another day"),
        ("escape", "back to live"),
    ]
    FILTER_KEYS: ClassVar[Keys] = [("enter", "keep"), ("escape", "clear")]

    def __init__(self, slug: str) -> None:
        super().__init__()
        self.slug = slug
        self.day: date | None = None
        self._loading = False
        self._waiting: list[Exchange] = []
        self._drawn = 0.0

    @property
    def prehole(self) -> PreholeApp:
        return cast("PreholeApp", self.app)

    @property
    def table(self) -> TrafficList:
        return self.query_one(TrafficList)

    def compose(self) -> ComposeResult:
        with Horizontal(id="top"):
            yield Static(id="summary")
            yield ClearLink()
        box = flat(Input(placeholder="filter:  post 5xx refused slow ws /path", id="filter"))
        box.__dict__["KEYS"] = self.FILTER_KEYS
        yield box
        yield Heading()
        yield TrafficList()

    def on_mount(self) -> None:
        if not self.query(TrafficList):
            return  # popped while being built
        self.table.KEYS = self.LIVE_KEYS
        self.go_live()
        every(self, 0.5, self._tick)
        every(self, _EVERY, self._flush)

    def primary(self) -> Widget:
        return self.table

    # -- what is shown

    def go_live(self) -> None:
        self.day, self._loading = None, False
        self._waiting.clear()  # the history holds them already
        table = self.table
        table.KEYS = self.LIVE_KEYS
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        url = proxy.url if proxy else ""
        table.empty = Text.assemble(
            ("nothing has fallen in yet\n\n", style.TEXT),
            ("point a tool at ", style.MUTED),
            (url, style.AMBER),
            ("  ·  press ", style.MUTED),
            ("2", f"bold {style.AMBER}"),
            (" to see how", style.MUTED),
        )
        table.load(proxy.history if proxy else [])
        self.summarise()

    async def show_day(self, day: date) -> None:
        self.day, self._loading = day, True
        table = self.table
        table.KEYS = self.DAY_KEYS
        table.empty = Text("reading the log…", style.MUTED)
        table.load([])
        self.summarise()
        cast("DepthScreen", self.screen).refresh_keys()
        store = self.prehole.store
        nothing = "no requests in the log for that day"
        try:
            entries = await asyncio.to_thread(
                reader.access_entries, store.home, self.slug, day, CAP
            )
        except OSError:
            entries, nothing = [], "the log for that day cannot be read"
        if self.day != day:
            return
        self._loading = False
        table.empty = Text(nothing, style.MUTED)
        table.load(entries)
        self.summarise()
        self.prehole.found("history")

    def arrived(self, exchanges: list[Exchange]) -> None:
        if self.day is None:
            self._waiting += exchanges
            if time.monotonic() - self._drawn >= _EVERY:
                self._flush()

    def _flush(self) -> None:
        if self.day is None and self._waiting:
            batch, self._waiting = self._waiting, []
            self._drawn = time.monotonic()
            self.table.add(batch)
            self.summarise()

    def _tick(self) -> None:
        table = self.table
        if self.day is None and any(isinstance(i, Exchange) and not i.done for i in table.shown):
            table.refresh()

    def summarise(self) -> None:
        line = Text(no_wrap=True, overflow="ellipsis")
        table = self.table
        gap = "   " if self.size.width >= 100 else "  "  # `clear` needs its room at 80
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if self.day is not None:
            line.append(f"{self.day:%a %d %b}".lower(), f"bold {style.AMBER}")
            line.append(f"  from the log · {len(table.items)} requests", style.MUTED)
            if len(table.items) == CAP:
                line.append(" (the latest)", style.MUTED)
        elif proxy is not None:
            stats = proxy.stats
            for method, count in stats.by_method.most_common(4):
                line.append(method, style.method_style(method)).append(f" {count}{gap}", style.TEXT)
            if stats.denied:
                line.append(f"⊘ {stats.denied} refused{gap}", style.ROSE)
            if line:
                line.append("│  ", style.RIM)
            for name in sorted(stats.by_class):
                colour = style.status_style(int(name[0]) * 100)
                line.append(name, colour).append(f" {stats.by_class[name]}{gap}", style.TEXT)
            latency = stats.latency
            if latency.p50 is not None:
                line.append("│  p50 ", style.MUTED).append(style.human_ms(latency.p50))
                line.append(f"{gap}p95 ", style.MUTED).append(style.human_ms(latency.p95))
        if table.words:
            found = Text.assemble(
                (f"{len(table.shown)} of {len(table.items)}", style.AMBER),
                (f" match “{clean(' '.join(table.words))}”   ", style.MUTED),
            )
            line = found.append_text(line)
        if not line:
            line.append("waiting for the first request", style.MUTED)
        self.query_one("#summary", Static).update(line, layout=False)  # one line, always
        if not table.shown and table.words and table.items:
            table.empty = Text("nothing matches", style.MUTED)

    # -- keys

    def action_filter(self) -> None:
        self.add_class("filtering")
        self.query_one(Input).focus()

    def on_input_changed(self, event: Input.Changed) -> None:
        words = event.value.split()
        self.table.filter(words)
        if words:
            self.prehole.found("filter")
        self.summarise()

    def on_input_submitted(self) -> None:
        if not self.table.words:
            self.remove_class("filtering")
        self.table.focus()

    def action_history(self) -> None:
        try:
            days = reader.days(self.prehole.store.home, self.slug)
        except OSError:
            self.notify("the logs cannot be read", severity="warning")
            return

        async def chosen(day: date | str | None) -> None:
            if isinstance(day, date):
                self.run_worker(self.show_day(day), exclusive=True, group="day")
            elif day == "live":
                self.go_live()
                cast("DepthScreen", self.screen).refresh_keys()

        self.app.push_screen(Days(days), chosen)

    def action_follow(self) -> None:
        self.table.follow_again()

    def action_clear(self) -> None:
        from prehole.tui.dialogs import Confirm

        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy is None:
            return
        try:
            found = reader.summary(self.prehole.store.home, self.slug)
        except OSError:
            self.notify("the logs cannot be read", severity="warning")
            return
        if not (found.files or proxy.history or proxy.stats.total):
            self.notify("nothing to clear", timeout=2)
            return

        async def answer(yes: bool | None) -> None:
            if yes:
                self.run_worker(self.clear_logs(), group="clear")

        detail = clear_warning(clean(proxy.profile.name), found)
        self.app.push_screen(Confirm("clear the logs", detail, "clear"), answer)

    async def clear_logs(self) -> None:
        try:
            cleared = await self.prehole.supervisor.clear_logs(self.slug)
        except KeyError:
            return  # removed while the question was up
        except OSError as error:
            why = error.strerror or type(error).__name__
            self.notify(f"the logs were not cleared: {why}", markup=False, severity="error")
            cleared = None
        # news still waiting from before would bring old rows back
        self.prehole.catch_up()
        if self.query(TrafficList):
            self.go_live()
            cast("DepthScreen", self.screen).refresh_keys()
        if cleared is None:
            return
        if cleared.left:
            stayed = clean(", ".join(cleared.left))
            self.notify(f"could not delete {stayed}", markup=False, severity="warning", timeout=8)
        else:
            self.notify("logs cleared", timeout=2)

    def back(self) -> bool:
        """Undo one thing: the filter, then the history view. False if there was nothing to."""
        box = self.query_one(Input)
        if self.has_class("filtering"):
            box.value = ""
            self.table.filter([])
            self.remove_class("filtering")
            self.table.focus()
            self.summarise()
            return True
        if self.day is not None:
            self.go_live()
            cast("DepthScreen", self.screen).refresh_keys()
            return True
        return False

    def action_back(self) -> None:
        if not self.back():
            cast("DepthScreen", self.screen).action_climb()

    async def on_traffic_list_opened(self, event: TrafficList.Opened) -> None:
        item: object = event.item
        if isinstance(event.item, AccessEntry):
            started = time.monotonic()
            try:
                found = await asyncio.to_thread(
                    reader.find_har_entry, self.prehole.store.home, self.slug, event.item
                )
            except OSError:
                found = None
            item = found or event.item
            if time.monotonic() - started > 5:
                return  # the person has long moved on
        self.prehole.inspect(self.slug, item)

"""Where am I: the hole in cross-section, a row for each level, with the way back up."""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar, cast

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widget import Widget
from textual.widgets import Static

from prehole import style
from prehole.tui.base import DepthScreen
from prehole.tui.dig import Dig
from prehole.tui.request import Bytes, Request
from prehole.tui.surface import Surface
from prehole.tui.traffic import clean
from prehole.tui.wizard import Wizard

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp

WORDS = "every screen is one level down.\nenter digs, esc climbs back up."

# by how deep: (name when not there yet, what is there, how to get there)
_DEEPER = (
    ("surface", "every proxy, side by side", ""),
    ("a proxy", "traffic, connect, sign-in, rules, settings", "enter on a proxy"),
    ("a request", "one call: headers, bodies, timing", "enter on a request"),
    ("bytes · bedrock", "a body, byte for byte", "b on a request"),
)
_BEDROCK = 3
_WIZARD = "digging a new one, a question at a time"


def depth_of(screen: Screen) -> int:
    """How far down a kind of screen is, whatever is above it in the stack."""
    kinds: dict[type, int] = {Surface: 0, Dig: 1, Wizard: 1, Request: 2, Bytes: _BEDROCK}
    return kinds.get(type(screen), 1)


class Ground(Widget):
    """The line of the surface, open where the shaft goes down."""

    DEFAULT_CSS = "Ground { height: 1; width: 1fr; }"

    def render(self) -> Text:
        ground = ("━", style.MUTED)
        out = Text.assemble(ground, ground, ("┓    ┏", style.AMBER), no_wrap=True)
        return out.append(ground[0] * max(0, self.size.width - out.cell_len), ground[1])


class Level(Widget):
    """One stratum: a slice of the shaft, and what is at that depth."""

    DEFAULT_CSS = "Level { height: 3; width: 1fr; }"
    BINDINGS: ClassVar[list[BindingType]] = [Binding("enter", "choose", "climb there")]

    def __init__(
        self,
        name: str,
        what: str,
        *,
        screen: Screen | None = None,
        here: bool = False,
        bedrock: bool = False,
    ) -> None:
        super().__init__()
        self.level_name, self.what = name, what
        self.screen_there = screen  # None below where you are
        self.here, self.bedrock = here, bedrock
        self.can_focus = screen is not None
        self.set_class(screen is not None and not here, "above")

    def render(self) -> Text:
        reached = self.screen_there is not None
        above = reached and not self.here
        lit = self.has_focus or (above and self.is_mouse_over)
        width = self.size.width
        earth = ("▓▓", style.RIM) if self.bedrock else ("░░", style.RIM)
        wall = ("┃", style.AMBER) if reached else ("╎", style.MUTED)
        back = f" on {style.RIM}" if lit else ""

        def line(shaft: list[tuple[str, str]], words: Text, mark: Text | None = None) -> Text:
            out = Text.assemble(earth, *shaft, earth, " ")
            mark = mark or Text()
            room = width - out.cell_len - mark.cell_len - 2
            words.truncate(max(0, room), overflow="ellipsis", pad=True)
            start = len(out)
            out.append(" ").append_text(words).append_text(mark).append(" ")
            if back:
                out.stylize(back, start)
            return out

        if self.here:
            mark = Text("◉ you are here", f"bold {style.AMBER}")
        elif above:
            mark = Text("climb ↑", f"bold {style.AMBER}" if lit else style.MUTED)
        else:
            mark = None
        name = Text(clean(self.level_name), f"bold {style.TEXT}" if reached else style.MUTED)
        inside = [wall, ("    ", ""), wall]
        first = line(inside, name, mark)
        second = line(inside, Text(self.what, style.MUTED))
        if self.here:  # the bottom of what has been dug
            third = Text.assemble(earth, ("┗━━━━┛", style.AMBER), earth)
        else:
            third = Text.assemble(earth, *inside, earth, (" " + " ┈" * (width // 2), style.RIM))
        third.truncate(width)
        return Text("\n").join([first, second, third])

    def on_enter(self) -> None:
        self.refresh()

    def on_leave(self) -> None:
        self.refresh()

    def on_focus(self) -> None:
        self.refresh()

    def on_blur(self) -> None:
        self.refresh()

    def on_click(self, event: events.Click) -> None:
        event.stop()
        self.action_choose()

    def action_choose(self) -> None:
        if self.screen_there is not None:
            cast("WhereAmI", self.screen).choose(self.screen_there)


class WhereAmI(ModalScreen[None]):
    """The levels of the hole. Those above are buttons."""

    DEFAULT_CSS = f"""
    WhereAmI {{ align: center middle; background: {style.BG} 70%; }}
    WhereAmI > VerticalScroll {{
        width: 66; max-width: 96%; height: auto; max-height: 100%;
        background: {style.PANEL}; border: round {style.AMBER}; padding: 0 2;
        border-title-color: {style.TEXT}; border-title-style: bold;
        border-subtitle-color: {style.MUTED}; scrollbar-size-vertical: 1;
    }}
    WhereAmI Static {{ width: 1fr; height: auto; }}
    WhereAmI #words {{ margin: 1 0; color: {style.MUTED}; }}
    WhereAmI.short #words {{ margin: 0; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape,w,q", "dismiss", "close"),
        Binding("up,k", "step(-1)", "up", show=False),
        Binding("down,j", "step(1)", "down", show=False),
    ]

    def levels(self) -> list[Level]:
        """What has been dug, from the stack under this screen, then what is further down."""
        app = cast("PreholeApp", self.app)
        dug = [s for s in app.screen_stack if isinstance(s, DepthScreen) and s.crumb]
        rows = []
        for screen in dug:
            depth = depth_of(screen)
            name, what, _ = _DEEPER[depth]
            if depth != _BEDROCK:
                name = screen.crumb
            rows.append(
                Level(
                    name,
                    _WIZARD if isinstance(screen, Wizard) else what,
                    screen=screen,
                    here=screen is dug[-1],
                    bedrock=depth == _BEDROCK,
                )
            )
        for depth in range(depth_of(dug[-1]) + 1, len(_DEEPER)):
            name, _, how = _DEEPER[depth]
            rows.append(Level(name, how, bedrock=depth == _BEDROCK))
        return rows

    def compose(self) -> ComposeResult:
        box = VerticalScroll(can_focus=False)
        box.border_title = " where am i "
        rows = self.levels()
        climbable = any(row.has_class("above") for row in rows)
        box.border_subtitle = f" {'enter climbs there · ' if climbable else ''}esc closes "
        with box:
            yield Static(WORDS, id="words")
            yield Ground()
            yield from rows

    def on_mount(self) -> None:
        self.set_class(self.app.size.height < 26, "short")
        for row in self.query(Level):  # none when it was taken away while it was opening
            if row.here:
                row.focus()

    def action_step(self, by: int) -> None:
        rows = [row for row in self.query(Level) if row.can_focus]
        focused = cast("Level", self.focused)
        at = rows.index(focused) if focused in rows else len(rows) - 1
        rows[max(0, min(len(rows) - 1, at + by))].focus()

    def choose(self, level: Screen) -> None:
        app = cast("PreholeApp", self.app)
        self.dismiss()
        app.climb_to(level)  # which does nothing if that is where we are

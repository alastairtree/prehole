"""Moving about a page with the arrow keys: from the tabs, down through what can have the focus."""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar, cast

from textual.binding import Binding, BindingType
from textual.containers import Horizontal
from textual.widget import Widget
from textual.widgets import Select, TextArea

if TYPE_CHECKING:
    from prehole.tui.dig import Dig

# for whatever has nothing better to do with them; a scrolling box would scroll
ARROWS: list[BindingType] = [
    Binding("left", "screen.across(-1)", "tab to the left", show=False),
    Binding("right", "screen.across(1)", "tab to the right", show=False),
    Binding("up", "screen.step(-1)", "up, back to the tabs in the end", show=False),
    Binding("down", "screen.step(1)", "down, into the page", show=False),
]


def rows_of(pane: Widget, chain: list[Widget]) -> list[list[Widget]]:
    """What can have the focus on a page, by line: things side by side share one."""
    rows: list[list[Widget]] = []
    for widget in chain:
        if pane not in widget.ancestors:
            continue
        beside = rows and isinstance(widget.parent, Horizontal)
        if beside and rows[-1][-1].parent is widget.parent:
            rows[-1].append(widget)
        else:
            rows.append([widget])
    return rows


class Pick(Select):
    """A list to pick from that opens with enter or space, so that up and down move on."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("up", "screen.step(-1)", show=False),
        Binding("down", "screen.step(1)", show=False),
    ]


class Lines(TextArea):
    """A box of lines that the arrow keys can also leave, over its first and last one."""

    @property
    def _dig(self) -> Dig:
        return cast("Dig", self.screen)

    def action_cursor_up(self, select: bool = False) -> None:
        if not select and self.cursor_at_first_line:
            self._dig.action_step(-1)
        else:
            super().action_cursor_up(select)

    def action_cursor_down(self, select: bool = False) -> None:
        if not select and self.cursor_at_last_line:
            self._dig.action_step(1)
        else:
            super().action_cursor_down(select)

    def action_cursor_left(self, select: bool = False) -> None:
        if not select and self.cursor_at_start_of_text:
            self._dig.action_across(-1)
        else:
            super().action_cursor_left(select)

    def action_cursor_right(self, select: bool = False) -> None:
        if not select and self.cursor_at_end_of_text:
            self._dig.action_across(1)
        else:
            super().action_cursor_right(select)

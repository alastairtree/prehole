"""The one-line controls: a switch in our own glyphs, and a flat text field."""

from __future__ import annotations

from typing import ClassVar

from rich.text import Text
from textual.binding import Binding, BindingType
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Input

from prehole import style


def flat(field: Input) -> Input:
    """A one-line field. Set on the widget, as the app's stylesheet beats a widget's own."""
    field.styles.border = ("none", style.BG)
    field.styles.height = 1
    field.styles.padding = (0, 1)
    field.styles.background = style.PANEL
    return field


class Toggle(Widget, can_focus=True):
    """`━● on` or `●━ off`; space, enter or a click flips it."""

    DEFAULT_CSS = f"""
    Toggle {{ width: 8; height: 1; padding: 0 1; }}
    Toggle:focus {{ background: {style.RIM}; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [Binding("space,enter", "flip", "on or off")]

    class Changed(Message):
        def __init__(self, toggle: Toggle) -> None:
            super().__init__()
            self.toggle = toggle
            self.value = toggle.value

        @property
        def control(self) -> Toggle:
            return self.toggle

    def __init__(self, value: bool = False, *, id: str | None = None) -> None:
        super().__init__(id=id)
        self._value = value

    @property
    def value(self) -> bool:
        return self._value

    def set(self, value: bool) -> None:
        """Show a value without saying it changed."""
        self._value = value
        self.refresh()

    def render(self) -> Text:
        if self.value:
            return Text.assemble(("━●", style.TEAL), (" on", style.TEXT))
        return Text.assemble(("●━", style.MUTED), (" off", style.MUTED))

    def action_flip(self) -> None:
        self.set(not self.value)
        self.post_message(self.Changed(self))

    def on_click(self) -> None:
        self.focus()
        self.action_flip()

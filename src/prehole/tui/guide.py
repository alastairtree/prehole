"""The `?` screen: every key for where you were, and what the colours and marks mean."""

from __future__ import annotations

from collections.abc import Iterator
from typing import ClassVar

from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.dom import DOMNode
from textual.screen import ModalScreen
from textual.widgets import Static

from prehole import style

_NAMES = {
    "question_mark": "?",
    "escape": "esc",
    "slash": "/",
    "delete": "del",
    "backspace": "⌫",
    "up": "↑",
    "down": "↓",
    "left": "←",
    "right": "→",
}

MARKS = (
    (style.RUNNING, style.AMBER, "open"),
    (style.OFF, style.MUTED, "shut"),
    (style.NEEDS_SIGN_IN, style.ROSE, "needs you to sign in"),
    (style.FAILED, style.ROSE, "broken: it says why"),
    (style.READ_ONLY, style.TEAL, "read-only, or refused"),
    ("●", style.TEAL, "signed in"),
    ("(◉)", style.AMBER, "the hole; a name in it: sent from there"),
)

COLOURS = (
    (style.AMBER, "amber", "focus, keys, the rim"),
    (style.TEAL, "teal", "reads (GET) and good news"),
    (style.VIOLET, "violet", "writes (POST)"),
    (style.GOLD, "gold", "changes (PUT, PATCH), soon"),
    (style.ROSE, "rose", "DELETE, errors, refusals"),
    (style.MUTED, "muted", "everything secondary"),
)

Keys = list[tuple[str, str]]


def _title(node: DOMNode) -> str:
    """What to call the group of keys a widget or screen brings."""
    name = type(node).__name__
    words = "".join(f" {c.lower()}" if c.isupper() else c for c in name).strip()
    return {"proxy card": "this proxy", "broken card": "this file"}.get(words, f"in {words}")


def bound(node: DOMNode) -> Iterator[Binding]:
    """The described bindings prehole's own classes put on a node, one per action."""
    seen: set[str] = set()
    for cls in type(node).__mro__:
        if not cls.__module__.startswith("prehole"):
            continue
        for binding in cls.__dict__.get("BINDINGS", ()):
            if not isinstance(binding, Binding):
                binding = Binding(*binding)
            if not binding.description or binding.action == "start" or binding.action in seen:
                continue
            seen.add(binding.action)
            yield binding


def key_names(binding: Binding) -> str:
    """The keys of a binding as they are written on screen."""
    return " ".join(_NAMES.get(k.strip(), k.strip()) for k in binding.key.split(","))


def keys_of(node: DOMNode) -> Keys:
    """The keys prehole's own classes bind on a node, one row per action."""
    return [(key_names(b), b.description) for b in bound(node)]


class Guide(ModalScreen[None]):
    """Keys on the left, the legend on the right."""

    DEFAULT_CSS = f"""
    Guide {{ align: center middle; background: {style.BG} 70%; }}
    Guide VerticalScroll {{
        width: 92; max-width: 96%; height: auto; max-height: 100%;
        background: {style.PANEL}; border: round {style.AMBER}; padding: 1 2;
        border-title-color: {style.TEXT}; border-title-style: bold;
        border-subtitle-color: {style.MUTED}; scrollbar-size-vertical: 1;
    }}
    Guide Horizontal {{ height: auto; }}
    Guide .keys {{ width: 1fr; height: auto; }}
    Guide .legend {{ width: 1fr; height: auto; padding-left: 3; }}
    Guide.narrow Horizontal {{ layout: vertical; }}
    Guide.narrow .keys, Guide.narrow .legend {{ width: 100%; padding: 0; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape,question_mark,q,enter", "dismiss", "close")
    ]

    def groups(self) -> list[tuple[str, Keys]]:
        """(title, keys) for the screen underneath, what was focused first."""
        below = self.app.screen_stack[-2]
        node: DOMNode | None = below.focused
        groups: list[tuple[str, Keys]] = []
        while node is not None and node is not below:
            if keys := keys_of(node):
                groups.append((_title(node), keys))
            node = node.parent
        keys = keys_of(below)
        if getattr(below, "crumb", "") == "surface":  # there is nothing to climb to
            keys = [(key, what) for key, what in keys if what != "climb up"]
        if keys:
            groups.append(("on this screen", keys))
        everywhere = [*keys_of(self.app), ("ctrl+p", "find any action"), ("tab", "move focus")]
        groups.append(("everywhere", everywhere))
        return groups

    def compose(self) -> ComposeResult:
        left = []
        for title, rows in self.groups():
            table = Table.grid(padding=(0, 2))
            table.add_column(width=8, no_wrap=True)
            table.add_column(ratio=1)
            for key, what in rows:
                table.add_row(Text(key, f"bold {style.AMBER}"), Text(what, style.TEXT))
            left.append(Static(Text(title, style.MUTED)))
            left.append(Static(table))
            left.append(Static(""))
        marks = Table.grid(padding=(0, 2))
        marks.add_column(width=6, no_wrap=True)
        marks.add_column(ratio=1)
        for glyph, colour, meaning in MARKS:
            marks.add_row(Text(glyph, colour), Text(meaning, style.TEXT))
        colours = Table.grid(padding=(0, 2))
        colours.add_column(width=6, no_wrap=True)
        colours.add_column(ratio=1)
        for colour, name, meaning in COLOURS:
            colours.add_row(Text(name, colour), Text(meaning, style.TEXT))
        legend = [
            Static(Text("marks", style.MUTED)),
            Static(marks),
            Static(""),
            Static(Text("colours", style.MUTED)),
            Static(colours),
        ]
        box = VerticalScroll(
            Horizontal(Vertical(*left, classes="keys"), Vertical(*legend, classes="legend"))
        )
        box.border_title = " keys and marks "
        box.border_subtitle = " esc closes "
        yield box

    def on_mount(self) -> None:
        self.set_class(self.app.size.width < 84, "narrow")

    def on_resize(self) -> None:
        self.set_class(self.app.size.width < 84, "narrow")

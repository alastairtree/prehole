"""Field notes: a small find for each thing worth knowing. The tour, for people who skip tours."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, cast

from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Static

from prehole import style
from prehole.paths import Home

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp


@dataclass(frozen=True)
class Note:
    key: str
    glyph: str
    name: str
    hint: str  # before it is found: where to look
    what: str  # after: what it is for


NOTES = (
    Note("dig", "❖", "first dig", "go into a hole", "enter on a proxy shows what goes through"),
    Note("inspect", "◈", "core sample", "open one request", "headers, body and timing of a call"),
    Note("bedrock", "▣", "bedrock", "go as deep as it goes", "b shows the bytes themselves"),
    Note("filter", "⌖", "sieve", "narrow the traffic", "/ takes words: post 5xx refused"),
    Note("history", "❉", "strata", "look at an earlier day", "h reads traffic back from the logs"),
    Note(
        "rule-from-request",
        "✤",
        "new fence",
        "make a rule from a request",
        "a allows calls like this one, x refuses them",
    ),
    Note("try-rule", "◬", "dowsing rod", "test a rule first", "type a call, see the verdict"),
    Note("read-only", "⊘", "look, don't dig", "take away writing", "r lets only reads through"),
    Note("share", "✧", "spare map", "give a friend the way in", "s shares a profile, no secrets"),
    Note("duplicate", "◍", "twin shaft", "make a second one", "d copies a proxy, to try things"),
    Note("send-again", "✦", "echo", "send one again", "p repeats a request you are reading"),
    Note("motion", "❂", "still air", "make it all hold still", "m stops motion, and starts it"),
)
_BY_KEY = {note.key: note for note in NOTES}


def _file(home: Home) -> Path:
    return home.root / "finds.json"


def found(home: Home) -> set[str]:
    """Keys of the notes found so far."""
    try:
        kept = json.loads(_file(home).read_text(encoding="utf-8"))
        return {key for key in kept if key in _BY_KEY}
    except (OSError, ValueError, TypeError):
        return set()


def find(home: Home, key: str) -> Note | None:
    """Keep a find. Returns the note the first time only."""
    have = found(home)
    note = _BY_KEY.get(key)
    if note is None or key in have:
        return None
    # not being able to remember a find is nobody's problem
    with contextlib.suppress(OSError):
        fd, temp = tempfile.mkstemp(dir=home.root, prefix=".", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(sorted(have | {key}), file)
        os.replace(temp, _file(home))  # noqa: PTH105
        return note
    return None


class FieldNotes(ModalScreen[None]):
    """What has been dug up, and hints at what has not."""

    DEFAULT_CSS = f"""
    FieldNotes {{ align: center middle; background: {style.BG} 70%; }}
    FieldNotes VerticalScroll {{
        width: 78; max-width: 96%; height: auto; max-height: 92%;
        background: {style.PANEL}; border: round {style.AMBER}; padding: 1 2;
        border-title-color: {style.TEXT}; border-title-style: bold;
        border-subtitle-color: {style.MUTED}; scrollbar-size-vertical: 1;
    }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [Binding("escape,q,F,enter", "dismiss", "close")]

    def compose(self) -> ComposeResult:
        have = found(cast("PreholeApp", self.app).store.home)
        table = Table.grid(padding=(0, 2))
        table.add_column(width=1, no_wrap=True)
        table.add_column(width=15, no_wrap=True)
        table.add_column(ratio=1)
        for note in NOTES:
            if note.key in have:
                table.add_row(
                    Text(note.glyph, style.AMBER),
                    Text(note.name, f"bold {style.TEXT}"),
                    Text(note.what, style.MUTED),
                )
            else:
                table.add_row(
                    Text("·", style.MUTED), Text("· · ·", style.MUTED), Text(note.hint, style.MUTED)
                )
        box = VerticalScroll(Static(table))
        box.border_title = " field notes "
        box.border_subtitle = f" {len(have)} of {len(NOTES)} · esc closes "
        yield box

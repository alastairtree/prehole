"""The lane: one proxy drawn as a tunnel between the tool and the backend.

Requests run from left to right through the hole in the middle, and come back as responses,
coloured by status. Refused ones never get past the hole.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from enum import Enum, auto

from rich.segment import Segment
from rich.style import Style
from textual.strip import Strip
from textual.widget import Widget

from prehole.style import AMBER, GOLD, MUTED, RIM, ROSE, TEXT
from prehole.tui.base import every
from prehole.tunnel import TunnelState

# how the far end of a tunnel is drawn: its mark and colour
_FAR = {
    TunnelState.OPEN: ("◉", AMBER),
    TunnelState.CONNECTING: ("◌", GOLD),
    TunnelState.BROKEN: ("✕", GOLD),
    TunnelState.NEEDS_YOU: ("◌", ROSE),
    TunnelState.CLOSED: ("○", MUTED),
}


class _Leg(Enum):
    OUT = auto()  # on the way to the backend
    WAITING = auto()  # there, no answer yet
    BACK = auto()  # the response, or a refused request, on the way home


@dataclass
class _Runner:
    key: int
    colour: str
    refused: bool
    at: float = 0.0  # 0 the tool, 0.5 the hole, 1 the backend
    leg: _Leg = _Leg.OUT
    answer: str = ""  # colour of the response, once it is in


class Lane(Widget):
    """`send()` starts a request, `answer()` brings its response back."""

    DEFAULT_CSS = "Lane { height: 1; width: 1fr; }"
    MAX_RUNNERS = 40
    SPEED = 1.6  # lanes per second
    FPS = 18

    def __init__(self, *, open: bool = True, motion: bool = True, id: str | None = None) -> None:
        super().__init__(id=id)
        self.open = open
        self.motion = motion
        self.hop = ""  # the machine at the far end of a tunnel, shown in the hole
        self.far = TunnelState.CLOSED
        self._runners: deque[_Runner] = deque(maxlen=self.MAX_RUNNERS)

    def on_mount(self) -> None:
        self._timer = every(self, 1 / self.FPS, self._tick)
        self._timer.pause()

    def set_motion(self, on: bool) -> None:
        self.motion = on
        if not on:
            self._runners.clear()
            self.refresh()

    def set_hop(self, host: str, state: TunnelState = TunnelState.CLOSED) -> None:
        if (host, state) != (self.hop, self.far):
            self.hop, self.far = host, state
            self.refresh()

    def _mouth(self, width: int) -> tuple[str, str]:
        """The hole as drawn, and the colour of its lip."""
        if not self.hop:
            return ("(◉)", AMBER) if self.open else ("(○)", MUTED)
        glyph, colour = _FAR[self.far if self.open else TunnelState.CLOSED]
        room = width - 8  # some track must show each side
        name = self.hop if len(self.hop) <= room else f"{self.hop[: max(0, room - 1)]}…"
        return (f"({glyph} {name})" if room >= 2 else f"({glyph})"), colour

    def set_open(self, open: bool) -> None:
        self.open = open
        if not open:
            self._runners.clear()
        self.refresh()

    def send(self, key: int, colour: str, *, refused: bool = False) -> None:
        if self.motion and self.open:
            self._runners.append(_Runner(key, colour, refused))
            self._timer.resume()

    def answer(self, key: int, colour: str) -> None:
        for runner in self._runners:
            if runner.key == key:
                runner.answer = colour
                self._timer.resume()

    def advance(self, seconds: float) -> None:
        step = self.SPEED * seconds
        for runner in self._runners:
            if runner.leg is _Leg.BACK:
                runner.at -= step
                continue
            wall = 1.0
            if runner.refused:  # just short of the hole, however wide it is
                width = max(2, self.size.width)
                edge = width // 2 - len(self._mouth(width)[0]) // 2 - 1
                wall = min(0.47, max(0.0, edge / (width - 1))) if width > 2 else 0.47
            runner.at = min(wall, runner.at + step)
            if runner.at < wall:
                continue
            runner.leg = _Leg.WAITING
            if runner.refused or runner.answer:
                runner.leg = _Leg.BACK
                runner.colour = ROSE if runner.refused else runner.answer
        # not only from the front: an old request still waiting must not keep the gone ones
        home = [r for r in self._runners if r.at < 0]
        for runner in home:
            self._runners.remove(runner)
        self.refresh()

    def _tick(self) -> None:
        self.advance(1 / self.FPS)
        if not self._runners or all(r.leg is _Leg.WAITING for r in self._runners):
            self._timer.pause()  # nothing moves until the next request or answer

    def render_line(self, y: int) -> Strip:
        width = self.size.width
        track = Style(color=RIM)
        cells: list[tuple[str, Style]] = [("╌" if self.open else " ", track)] * width
        if self.hop and self.far is not TunnelState.OPEN:
            # there is no way on from here yet
            cells[width // 2 :] = [(" ", track)] * (width - width // 2)
        for runner in self._runners:
            if runner.at < 0:
                continue
            x = round(runner.at * (width - 1))
            behind = 1 if runner.leg is _Leg.BACK else -1
            for offset, glyph in ((2, "∙"), (1, "•"), (0, "●")):
                position = x + behind * offset
                moving = runner.leg is not _Leg.WAITING
                if 0 <= position < width and (moving or offset == 0):
                    cells[position] = (glyph, Style(color=runner.colour, dim=offset > 0))
        if width >= 7:
            glyphs, colour = self._mouth(width)
            lip = Style(color=colour, bold=self.open)
            start = width // 2 - len(glyphs) // 2
            for offset, glyph in enumerate(glyphs):
                named = self.hop and 3 <= offset < len(glyphs) - 1
                cells[start + offset] = (glyph, Style(color=TEXT) if named else lip)
        strip = Strip([Segment(text, style) for text, style in cells], width)
        return strip.apply_style(self.rich_style)  # our background, not the terminal's

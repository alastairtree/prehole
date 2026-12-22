"""The hole: a small animated tunnel that real requests fall into.

Two pixels per character cell (half blocks). Every pixel's position in the tunnel is worked out
once per size, and a frame only looks colours up, so it costs next to nothing to draw.
"""

from __future__ import annotations

import math
import random
from collections import deque
from dataclasses import dataclass, field
from functools import lru_cache

from rich.segment import Segment
from rich.style import Style
from textual.geometry import Size
from textual.strip import Strip
from textual.widget import Widget

from prehole.style import AMBER, BG, ROSE, VIOLET

RGB = tuple[int, int, int]


def rgb(colour: str) -> RGB:
    value = int(colour.lstrip("#"), 16)
    return value >> 16, value >> 8 & 255, value & 255


def mix(a: RGB, b: RGB, amount: float) -> RGB:
    amount = min(1.0, max(0.0, amount))
    return (
        int(a[0] + (b[0] - a[0]) * amount),
        int(a[1] + (b[1] - a[1]) * amount),
        int(a[2] + (b[2] - a[2]) * amount),
    )


@lru_cache(maxsize=8192)
def _style(top: RGB, bottom: RGB) -> Style:
    return Style.parse(
        f"rgb({top[0]},{top[1]},{top[2]}) on rgb({bottom[0]},{bottom[1]},{bottom[2]})"
    )


_BG, _AMBER, _VIOLET, _ROSE = rgb(BG), rgb(AMBER), rgb(VIOLET), rgb(ROSE)
_DEEP: RGB = (5, 3, 9)
_RADII, _SHADES = 28, 12
_RIM = 25  # radius index where the lip starts


def _palette() -> list[list[RGB]]:
    """[distance from the centre][ring brightness] -> colour: amber rim, violet walls, darkness."""
    table = []
    for i in range(_RADII):
        r = i / (_RADII - 1)
        wall = mix(_VIOLET, _AMBER, (r - 0.45) / 0.5)
        light = r**1.7
        table.append(
            [mix(_DEEP, wall, light * (0.16 + 0.84 * s / (_SHADES - 1))) for s in range(_SHADES)]
        )
    return table


_PALETTE = _palette()


@dataclass
class _Faller:
    """A request on its way in. Refused ones reach the rim and are thrown back out."""

    colour: RGB
    refused: bool
    angle: float = field(default_factory=lambda: random.uniform(0, math.tau))  # noqa: S311
    age: float = 0.0

    LIFE = 1.5

    def position(self) -> tuple[float, float]:
        t = self.age / self.LIFE
        if self.refused:
            radius = 1.25 - 0.45 * t * 2 if t < 0.5 else 0.8 + (t - 0.5) * 1.1
            return radius, self.angle + (0.4 * t if t < 0.5 else 0.2)
        return 1.2 * (1 - t) ** 1.4, self.angle + 3.2 * t * t

    @property
    def gone(self) -> bool:
        return self.age >= self.LIFE


class Hole(Widget):
    """Animated tunnel. `drop()` throws a request in."""

    DEFAULT_CSS = "Hole { width: 32; height: 16; }"
    MAX_FALLERS = 24
    FPS = 14
    IDLE_FPS = 4  # the swirl alone is slow, and drawing it is most of what an idle prehole costs

    def __init__(self, *, motion: bool = True, id: str | None = None) -> None:
        super().__init__(id=id)
        self.motion = motion
        self._time = 0.0
        self._fallers: deque[_Faller] = deque(maxlen=self.MAX_FALLERS)
        self._pixels: list[list[tuple[int, float, float] | None]] = []
        self._canvas: list[list[RGB]] = []
        self._laid_out = Size(0, 0)
        self._since_draw = 0.0

    def on_mount(self) -> None:
        self._timer = self.set_interval(1 / self.FPS, self._tick, pause=not self.motion)

    def set_motion(self, on: bool) -> None:
        self.motion = on
        if on:
            self._timer.resume()
        else:
            self._timer.pause()
            self._fallers.clear()
            self.refresh()

    def drop(self, colour: str, *, refused: bool = False) -> None:
        if self.motion:
            self._fallers.append(_Faller(rgb(colour), refused))

    def advance(self, seconds: float) -> None:
        """Move time on (the timer does this; screenshots and tests call it themselves)."""
        self._time += seconds * (1 + min(len(self._fallers), 8) * 0.18)
        for faller in self._fallers:
            faller.age += seconds
        while self._fallers and self._fallers[0].gone:
            self._fallers.popleft()
        self._canvas = []
        self.refresh()

    def _tick(self) -> None:
        self._since_draw += 1 / self.FPS
        if self.is_on_screen and (self._fallers or self._since_draw >= 1 / self.IDLE_FPS):
            seconds, self._since_draw = self._since_draw, 0.0
            self.advance(seconds)

    def _layout_pixels(self, size: Size) -> None:
        width, height = size.width, size.height * 2
        cx, cy, radius = (width - 1) / 2, (height - 1) / 2, min(width, height) / 2 - 1.5
        self._pixels = []
        for y in range(height):
            row: list[tuple[int, float, float] | None] = []
            for x in range(width):
                dx, dy = (x - cx) / radius, (y - cy) / radius
                r = math.hypot(dx, dy)
                if r > 1.12:
                    row.append(None)
                    continue
                ring = math.log(max(r, 0.03)) * 9.0 + math.atan2(dy, dx) * 1.0
                edge = 1.0 if r <= 1 else max(0.0, 1 - (r - 1) / 0.12)
                row.append((min(_RADII - 1, int(r * (_RADII - 1))), ring, edge * (1 - 0.25 * dy)))
            self._pixels.append(row)
        self._laid_out, self._geometry = size, (cx, cy, radius)

    def _draw(self) -> None:
        if self._laid_out != self.size:
            self._layout_pixels(self.size)
        phase, sin, top_shade = self._time * 2.2, math.sin, _SHADES - 1
        frame: list[list[RGB]] = []
        for row in self._pixels:
            out: list[RGB] = []
            for pixel in row:
                if pixel is None:
                    out.append(_BG)
                    continue
                radius, ring, light = pixel
                shade = (0.5 + 0.5 * sin(ring + phase)) ** 2
                if radius >= _RIM:  # the lip is always lit
                    shade = 0.55 + 0.45 * shade
                shade *= min(1.0, light)
                colour = _PALETTE[radius][int(shade * top_shade)]
                out.append(colour if light >= 0.75 else mix(_BG, colour, light / 0.75))
            frame.append(out)
        cx, cy, scale = self._geometry
        for faller in self._fallers:
            now = faller.age
            for back in range(5):  # a short tail
                faller.age = max(0.0, now - back * 0.045)
                r, angle = faller.position()
                x, y = (
                    round(cx + math.cos(angle) * r * scale),
                    round(cy + math.sin(angle) * r * scale),
                )
                if 0 <= y < len(frame) and 0 <= x < len(frame[0]):
                    glow = (1 - back / 5) * (0.35 + 0.65 * min(1.0, r))
                    frame[y][x] = mix(frame[y][x], faller.colour, glow)
            faller.age = now
        self._canvas = frame

    def render_line(self, y: int) -> Strip:
        if not self._canvas or self._laid_out != self.size:
            self._draw()
        top, bottom = self._canvas[y * 2], self._canvas[y * 2 + 1]
        segments, run, previous = [], 0, None
        for pair in zip(top, bottom, strict=True):
            if pair != previous and previous is not None:
                segments.append(Segment("▀" * run, _style(*previous)))
                run = 0
            previous = pair
            run += 1
        if previous is not None:
            segments.append(Segment("▀" * run, _style(*previous)))
        return Strip(segments, self.size.width)

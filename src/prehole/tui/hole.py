"""The hole: a small animated tunnel that real requests fall into.

Two pixels per character cell (half blocks). Every pixel's position in the tunnel is worked out
once per size, and a frame only looks colours up, so it costs next to nothing to draw.

When every proxy is shut the hole is too: it goes dark, the lip turns rose and a board slides
across it, like a no-entry sign. On a terminal with 256 colours it draws with its own ramp,
dithered, as the nearest of those colours to the real ones are olive, maroon and grey.
"""

from __future__ import annotations

import itertools
import math
import random
from collections import deque
from dataclasses import dataclass, field
from functools import lru_cache

from rich.color import Color
from rich.segment import Segment
from rich.style import Style
from textual.geometry import Size
from textual.strip import Strip
from textual.widget import Widget

from prehole.style import AMBER, BG, GOLD, ROSE, TEAL, TEXT, VIOLET
from prehole.tui.xterm import lightness, rgb_of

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

# xterm colours from dark to light, violet on the way to amber: nothing olive or maroon
RAMP = (16, 232, 233, 234, 235, 236, 54, 60, 97, 98, 134, 140, 176, 175, 216, 215, 222)
_GROUND = RAMP.index(233)  # the colour around the hole
LIP = (175, 216, 215, 215, 222)
SHUT_LIP = (89, 125, 168, 204, 211)
# a request falling: its head, then the tail fading behind it
_TRAILS = {
    rgb(TEAL): (122, 79, 37, 23, 23),
    rgb(VIOLET): (183, 141, 98, 60, 54),
    rgb(GOLD): (229, 222, 216, 175, 97),
    rgb(ROSE): (217, 204, 168, 132, 96),
    rgb(AMBER): (223, 215, 216, 175, 97),
    rgb(TEXT): (231, 189, 146, 103, 60),
}
_BOARD, _BOARD_EDGE, _NAIL = 189, 146, 60  # xterm colours of the board
_BAYER = ((0, 8, 2, 10), (12, 4, 14, 6), (3, 11, 1, 9), (15, 7, 13, 5))
_THRESHOLDS = tuple(tuple((v + 0.5) / 16 for v in row) for row in _BAYER)


_RAMP_LIGHT = tuple(lightness(rgb_of(i)) for i in RAMP)


def ramp_position(colour: RGB) -> float:
    """Where on RAMP a colour belongs, by how light it looks."""
    light = lightness(colour)
    for i, (low, high) in enumerate(itertools.pairwise(_RAMP_LIGHT)):
        if light < high:
            return i + max(0.0, light - low) / (high - low)
    return len(RAMP) - 1.0


_POSITIONS = [[ramp_position(colour) for colour in row] for row in _PALETTE]


@lru_cache(maxsize=4096)
def _indexed_style(top: int, bottom: int) -> Style:
    return Style(color=Color.from_ansi(top), bgcolor=Color.from_ansi(bottom))


def ease(t: float) -> float:
    return t * t * (3 - 2 * t)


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
    SLIDE = 0.6  # seconds to shut, or to open

    def __init__(self, *, motion: bool = True, id: str | None = None) -> None:
        super().__init__(id=id)
        self.motion = motion
        self._time = 0.0
        self._fallers: deque[_Faller] = deque(maxlen=self.MAX_FALLERS)
        self._pixels: list[list[tuple[int, float, float] | None]] = []
        self._canvas: list[list] = []  # RGB, or xterm colour numbers
        self._indexed = False
        self.closed = False
        self.shut = 0.0  # how far the board has got: 0 open, 1 across
        self._drawn = False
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
            self.shut = float(self.closed)
            self._canvas = []
            self.refresh()

    def set_closed(self, closed: bool) -> None:
        """Shut or open the hole. It slides, unless it has not been seen yet or motion is off."""
        if closed == self.closed:
            return
        self.closed = closed
        if closed:
            self._fallers.clear()
        if not self.motion or not self._drawn:
            self.shut = float(closed)
            self._canvas = []
            self.refresh()

    def drop(self, colour: str, *, refused: bool = False) -> None:
        if self.motion and not self.closed:
            self._fallers.append(_Faller(rgb(colour), refused))

    def advance(self, seconds: float) -> None:
        """Move time on (the timer does this; screenshots and tests call it themselves)."""
        step = seconds / self.SLIDE
        self.shut = min(1.0, self.shut + step) if self.closed else max(0.0, self.shut - step)
        # the swirl slows to a stop as the board comes over
        self._time += seconds * (1 + min(len(self._fallers), 8) * 0.18) * (1 - ease(self.shut))
        for faller in self._fallers:
            faller.age += seconds
        while self._fallers and self._fallers[0].gone:
            self._fallers.popleft()
        self._canvas = []
        self.refresh()

    def _tick(self) -> None:
        sliding = self.shut != float(self.closed)
        if self.closed and not sliding and not self._fallers:
            self._since_draw = 0.0  # nothing moves behind a shut hole
            return
        self._since_draw = min(self._since_draw + 1 / self.FPS, 1 / self.IDLE_FPS)
        due = self._fallers or sliding or self._since_draw >= 1 / self.IDLE_FPS
        if self.is_on_screen and due:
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
        self._indexed = self.app.console.color_system not in (None, "truecolor")
        shut = ease(self.shut)
        frame = self._walls_indexed(shut) if self._indexed else self._walls(shut)
        self._draw_fallers(frame)
        if shut:
            self._draw_board(frame, shut)
        self._canvas = frame

    def _shade(self, radius: int, ring: float, light: float) -> int:
        shade = (0.5 + 0.5 * math.sin(ring + self._time * 2.2)) ** 2
        if radius >= _RIM:  # the lip is always lit
            shade = 0.55 + 0.45 * shade
        return int(shade * min(1.0, light) * (_SHADES - 1))

    def _walls(self, shut: float) -> list[list[RGB]]:
        frame: list[list[RGB]] = []
        lip = _RIM - round(2 * shut)  # a shut hole has a thicker one, to read as a sign
        dim_rose = mix(_BG, _ROSE, 0.16)
        for row in self._pixels:
            out: list[RGB] = []
            for pixel in row:
                if pixel is None:
                    out.append(_BG)
                    continue
                radius, ring, light = pixel
                colour = _PALETTE[radius][self._shade(radius, ring, light)]
                if shut and radius >= lip:
                    colour = mix(colour, mix(_BG, _ROSE, 0.2 + 0.65 * min(1.2, light)), shut)
                elif shut:
                    # the light goes out; what is left of the walls is a faint rose
                    dark = mix(colour, mix(_DEEP, dim_rose, radius / lip), 0.86)
                    colour = mix(colour, dark, shut)
                out.append(colour if light >= 0.75 else mix(_BG, colour, light / 0.75))
            frame.append(out)
        return frame

    def _walls_indexed(self, shut: float) -> list[list[int]]:
        frame: list[list[int]] = []
        lip = _RIM - round(2 * shut)
        dim = 1 - 0.8 * shut
        for y, row in enumerate(self._pixels):
            out: list[int] = []
            thresholds = _THRESHOLDS[y % 4]
            for x, pixel in enumerate(row):
                if pixel is None:
                    out.append(RAMP[_GROUND])
                    continue
                radius, ring, light = pixel
                shade = self._shade(radius, ring, light)
                edge = min(1.0, light / 0.75)
                threshold = thresholds[x % 4]
                if radius >= lip and edge > threshold:
                    ramp = SHUT_LIP if shut > threshold else LIP
                    if radius >= _RIM or ramp is SHUT_LIP:
                        level = 0.9 if radius < _RIM else shade / (_SHADES - 1)
                        out.append(ramp[int(level * (len(ramp) - 1) + threshold)])
                        continue
                position = _POSITIONS[radius][shade] * dim
                position = _GROUND + (position - _GROUND) * edge
                out.append(RAMP[min(len(RAMP) - 1, int(position + threshold))])
            frame.append(out)
        return frame

    def _draw_fallers(self, frame: list[list]) -> None:
        cx, cy, scale = self._geometry
        for faller in self._fallers:
            now = faller.age
            for back in range(4, -1, -1):  # a short tail, the head drawn last
                faller.age = max(0.0, now - back * 0.045)
                r, angle = faller.position()
                x, y = (
                    round(cx + math.cos(angle) * r * scale),
                    round(cy + math.sin(angle) * r * scale),
                )
                if not (0 <= y < len(frame) and 0 <= x < len(frame[0])):
                    continue
                if self._indexed:
                    trail = _TRAILS.get(faller.colour, _TRAILS[rgb(TEXT)])
                    frame[y][x] = trail[min(4, back + (r < 0.5) + (r < 0.25))]
                else:
                    glow = (1 - back / 5) * (0.35 + 0.65 * min(1.0, r))
                    frame[y][x] = mix(frame[y][x], faller.colour, glow)
            faller.age = now

    def _draw_board(self, frame: list[list], shut: float) -> None:
        """The level bar of a no-entry sign, nailed across, sliding in from the left."""
        cx, cy, radius = self._geometry
        half = radius * 1.02
        thick = max(2, round(radius * 0.34))
        top = round(cy - (thick - 1) / 2)
        middle = cx - (1 - shut) * (cx + half + 1)
        left, right = round(middle - half), round(middle + half)
        if self._indexed:
            face, edge, nail = _BOARD, _BOARD_EDGE, _NAIL
            shadow = RAMP[0]
        else:
            face, edge = rgb(TEXT), mix(rgb(TEXT), _VIOLET, 0.5)
            nail, shadow = mix(_VIOLET, _BG, 0.55), mix(_BG, _DEEP, 0.5)
        width = len(frame[0])
        for y in range(top, top + thick + 1):
            if not 0 <= y < len(frame):
                continue
            under = y == top + thick
            for x in range(max(0, left), min(width, right + 1)):
                corner = x in (left, right) and y in (top, top + thick - 1)
                if corner and thick > 2:
                    continue
                if under:  # the shadow it throws on what is behind
                    frame[y][x] = shadow
                    continue
                frame[y][x] = edge if y == top + thick - 1 else face
                nailed = thick > 3 and y in (top + thick // 2 - 1, top + thick // 2)
                if nailed and (left + 2 <= x <= left + 3 or right - 3 <= x <= right - 2):
                    frame[y][x] = nail

    def render_line(self, y: int) -> Strip:
        if not self._canvas or self._laid_out != self.size:
            self._draw()
        self._drawn = True
        make = _indexed_style if self._indexed else _style
        top, bottom = self._canvas[y * 2], self._canvas[y * 2 + 1]
        segments, run, previous = [], 0, None
        for pair in zip(top, bottom, strict=True):
            if pair != previous and previous is not None:
                segments.append(Segment("▀" * run, make(*previous)))
                run = 0
            previous = pair
            run += 1
        if previous is not None:
            segments.append(Segment("▀" * run, make(*previous)))
        return Strip(segments, self.size.width)

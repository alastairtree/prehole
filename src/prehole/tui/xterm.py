"""Looking good on a terminal with 256 colours, where nearest-colour rounding does not.

Rich rounds a dark violet to black, maroon or navy. So the few dark colours of the frame are
given their greys here, and the hole draws with colours picked for it (see hole.py).
"""

from __future__ import annotations

from functools import lru_cache

from rich.color import Color
from rich.segment import Segment
from rich.style import Style
from textual.color import Color as Background
from textual.filter import LineFilter

from prehole import style

RGB = tuple[int, int, int]

_LEVELS = (0, 95, 135, 175, 215, 255)


def rgb_of(index: int) -> RGB:
    """What an xterm colour from 16 up looks like."""
    if index >= 232:
        grey = 8 + 10 * (index - 232)
        return grey, grey, grey
    cube = index - 16
    return _LEVELS[cube // 36], _LEVELS[cube // 6 % 6], _LEVELS[cube % 6]


def lightness(colour: RGB) -> float:
    """Perceived lightness, 0 to 1 (the L of OKLab)."""
    r, g, b = ((c / 255 / 12.92) if c <= 10 else (((c / 255 + 0.055) / 1.055) ** 2.4)
               for c in colour)  # fmt: skip
    l_ = 0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b
    m_ = 0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b
    s_ = 0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b
    return (
        0.2104542553 * l_ ** (1 / 3) + 0.7936177850 * m_ ** (1 / 3) - 0.0040720468 * s_ ** (1 / 3)
    )


def _hex(colour: str) -> RGB:
    value = int(colour.lstrip("#"), 16)
    return value >> 16, value >> 8 & 255, value & 255


_CUBE = frozenset(
    (r, g, b) for r in _LEVELS for g in _LEVELS for b in _LEVELS
)  # picked on purpose, so left as they are


def _muddies(colour: RGB) -> bool:
    """Too dark to round well: the frame's own, or something dimmed behind a dialog."""
    return max(colour) < 80 or (max(colour) < 128 and colour not in _CUBE)


# the frame: each step must stay visibly apart from the one under it
GREYS = {_hex(style.BG): 233, _hex(style.BAR): 235, _hex(style.PANEL): 234, _hex(style.RIM): 238}


@lru_cache(maxsize=1024)
def dark_grey(colour: RGB) -> RGB:
    """The grey a dark colour is shown as."""
    index = GREYS.get(colour)
    if index is None:
        luma = 0.2126 * colour[0] + 0.7152 * colour[1] + 0.0722 * colour[2]
        index = 232 + max(0, min(23, round((luma - 8) / 10)))
    return rgb_of(index)


@lru_cache(maxsize=2048)
def _restyle(old: Style) -> Style:
    colours = []
    for colour in (old.color, old.bgcolor):
        triplet = colour.triplet if colour is not None else None
        if triplet is not None and _muddies(rgb := (triplet.red, triplet.green, triplet.blue)):
            colour = Color.from_rgb(*dark_grey(rgb))
        colours.append(colour)
    if colours == [old.color, old.bgcolor]:
        return old
    return old + Style.from_color(*colours)


class DarkGreys(LineFilter):
    """Every dark colour on screen as a grey of much the same weight."""

    def apply(self, segments: list[Segment], background: Background) -> list[Segment]:
        return [
            Segment(text, None if style_ is None else _restyle(style_))
            for text, style_, _ in segments
        ]

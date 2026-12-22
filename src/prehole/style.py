"""The shared look: one palette, a few glyphs and number formats, for the CLI and the UI."""

from __future__ import annotations

# dark earth with an amber lamp
BG = "#0d0b14"
PANEL = "#15121f"
RIM = "#2a2438"
BAR = "#1d192b"  # the header and the key bar
TEXT = "#e8e3f0"
MUTED = "#8b83a0"
AMBER = "#ffb454"  # the accent
TEAL = "#7ee0d0"  # good, and reads
ROSE = "#ff6b8b"  # errors and denials
VIOLET = "#b794ff"  # writes
GOLD = "#f5d76e"  # warnings

RUNNING = "◉"
OFF = "○"
FAILED = "✕"
NEEDS_SIGN_IN = "◌"
READ_ONLY = "⊘"

_METHODS = {
    "GET": TEAL,
    "HEAD": TEAL,
    "OPTIONS": TEAL,
    "POST": VIOLET,
    "PUT": GOLD,
    "PATCH": GOLD,
    "DELETE": ROSE,
    "WS": AMBER,
}


def method_style(method: str) -> str:
    return _METHODS.get(method.upper(), TEXT)


def status_style(code: int | None) -> str:
    if code is None:
        return MUTED
    if code >= 500:
        return ROSE
    if code >= 400:
        return GOLD
    return MUTED if code >= 300 else TEAL


def human_bytes(size: float) -> str:
    for unit in ("B", "kB", "MB", "GB"):
        if size < 999.5 or unit == "GB":
            break
        size /= 1000
    return f"{size:.0f} {unit}" if unit == "B" or size >= 9.95 else f"{size:.1f} {unit}"


def human_ms(ms: float | None) -> str:
    if ms is None:
        return "-"
    if ms < 9.95:
        return f"{ms:.1f}ms"
    if ms < 999.5:
        return f"{ms:.0f}ms"
    seconds = ms / 1000
    return f"{seconds:.1f}s" if seconds < 59.95 else human_age(seconds)


def human_age(seconds: float) -> str:
    """A duration in its two largest units at most: "42s", "4m", "2h 10m", "3d 4h"."""
    total = max(0, int(seconds))
    if total < 60:
        return f"{total}s"
    minutes = total // 60
    if minutes < 60:
        return f"{minutes}m"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {minutes}m" if minutes else f"{hours}h"
    days, hours = divmod(hours, 24)
    return f"{days}d {hours}h" if hours else f"{days}d"

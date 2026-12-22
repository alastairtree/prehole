"""What the terminal can show, settled before Textual is imported, which is when it looks."""

from __future__ import annotations

from collections.abc import MutableMapping

_PROGRAMS = (
    "iTerm.app",
    "vscode",
    "WezTerm",
    "ghostty",
    "Hyper",
    "mintty",
    "rio",
    "WarpTerminal",
)
_MARKERS = ("WT_SESSION", "KITTY_WINDOW_ID", "KONSOLE_VERSION", "ALACRITTY_WINDOW_ID")
# every Windows console since Windows 10 can, but these say where prehole runs, not who is looking
_WSL = ("WSL_DISTRO_NAME", "WSL_INTEROP")
_NAMES = ("kitty", "ghostty", "alacritty", "foot", "direct")
_CHOICES = {"truecolor": "truecolor", "24bit": "truecolor", "256": "256", "16": "standard"}


def prepare(environ: MutableMapping[str, str]) -> None:
    """Ask for full colour where the terminal is known to have it and does not say so."""
    if choice := _CHOICES.get(environ.get("PREHOLE_COLORS", "").strip().lower()):
        environ["TEXTUAL_COLOR_SYSTEM"] = choice
    elif "TEXTUAL_COLOR_SYSTEM" not in environ and truecolor(environ):
        environ["COLORTERM"] = "truecolor"


def truecolor(environ: MutableMapping[str, str]) -> bool:
    """Whether a terminal that says nothing of its colours is known to do all of them."""
    term = environ.get("TERM", "").lower()
    program = environ.get("TERM_PROGRAM", "")
    if environ.get("COLORTERM") or "NO_COLOR" in environ or program == "Apple_Terminal":
        return False
    if term in ("dumb", "linux") or term.startswith("screen"):
        return False
    # Under tmux and GNU screen the rest tells of the terminal around them, or of one long gone.
    # They round full colour to 256 themselves, and worse than prehole does.
    if environ.get("TMUX") or environ.get("STY"):
        return False
    if program in _PROGRAMS or any(environ.get(name) for name in _MARKERS):
        return True
    remote = environ.get("SSH_CONNECTION") or environ.get("SSH_TTY")
    if not remote and any(environ.get(name) for name in _WSL):
        return True
    vte = environ.get("VTE_VERSION", "")
    return (vte.isdigit() and int(vte) >= 3600) or any(name in term for name in _NAMES)

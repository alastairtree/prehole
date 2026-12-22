"""What the UI remembers between runs, in `ui.json` in the prehole home."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from pathlib import Path

from prehole.paths import Home
from prehole.shell import Shell, current


def shells(system: str = os.name) -> tuple[Shell, ...]:
    """The shells the connect tab offers, the likely ones first; zsh is written just as bash is."""
    unix = (Shell.bash, Shell.fish, Shell.dotenv)
    return (Shell.powershell, *unix) if system == "nt" else (*unix, Shell.powershell)


def _read(home: Home) -> dict:
    try:
        data = json.loads((home.root / "ui.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


# choices that are not written down, kept for as long as prehole runs
_unsaved: dict[Path, Shell] = {}
# what was written down before this run changed it
_before: dict[Path, object] = {}


def _passing(shell: object, system: str) -> bool:
    """PowerShell away from Windows: more likely a look at it than where the person lives."""
    return shell == Shell.powershell and system != "nt"


def shell_of(home: Home, system: str = os.name) -> Shell:
    """The shell to show text for: the one chosen last, else the one in use."""
    if home.root in _unsaved:
        return _unsaved[home.root]
    chosen = _read(home).get("shell")
    if chosen in shells(system) and not _passing(chosen, system):
        return Shell(chosen)
    here = current(system=system)
    return Shell.bash if here is Shell.zsh else here


def keep_shell(home: Home, shell: Shell, system: str = os.name) -> None:
    _unsaved[home.root] = shell
    data = _read(home)
    before = _before.setdefault(home.root, data.pop("shell", None))
    passing = _passing(shell, system)
    if not passing:
        data["shell"] = shell.value
    elif before is not None:  # and not what `o` went by on the way here
        data["shell"] = before
    # not being able to write a choice down is nobody's problem
    with contextlib.suppress(OSError):
        fd, temp = tempfile.mkstemp(dir=home.root, prefix=".", suffix=".tmp")  # mode 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                json.dump(data, file)
            os.replace(temp, home.root / "ui.json")  # noqa: PTH105
            if not passing:
                del _unsaved[home.root]
        except OSError:
            Path(temp).unlink(missing_ok=True)
            raise

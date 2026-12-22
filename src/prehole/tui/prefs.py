"""What the UI remembers between runs, in `ui.json` in the prehole home."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from pathlib import Path

from prehole.paths import Home
from prehole.shell import Shell, current

# the shells the connect tab offers; zsh is written exactly as bash is
SHELLS = (Shell.powershell, Shell.bash, Shell.fish, Shell.dotenv)


def _read(home: Home) -> dict:
    try:
        data = json.loads((home.root / "ui.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


# choices that could not be written down, kept for as long as prehole runs
_unsaved: dict[Path, Shell] = {}


def shell_of(home: Home) -> Shell:
    """The shell to show text for: the one chosen last, else the one in use."""
    chosen = _unsaved.get(home.root) or _read(home).get("shell")
    if chosen in SHELLS:
        return Shell(chosen)
    here = current()
    return Shell.bash if here is Shell.zsh else here


def keep_shell(home: Home, shell: Shell) -> None:
    # not being able to write a choice down is nobody's problem
    _unsaved[home.root] = shell
    with contextlib.suppress(OSError):
        fd, temp = tempfile.mkstemp(dir=home.root, prefix=".", suffix=".tmp")  # mode 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                json.dump({**_read(home), "shell": shell.value}, file)
            os.replace(temp, home.root / "ui.json")  # noqa: PTH105
            del _unsaved[home.root]
        except OSError:
            Path(temp).unlink(missing_ok=True)
            raise

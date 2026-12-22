"""Finds real shells to ask what they make of our quoting."""

from __future__ import annotations

import os
import shutil
from pathlib import Path


def _bash() -> str | None:
    if os.name != "nt":
        return shutil.which("bash")
    # the bash found first on Windows starts WSL, which may hold no Linux
    git = Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Git" / "bin" / "bash.exe"
    return str(git) if git.exists() else None


BASH = _bash()
FISH = shutil.which("fish")
POWERSHELLS = [path for name in ("pwsh", "powershell") if (path := shutil.which(name))]

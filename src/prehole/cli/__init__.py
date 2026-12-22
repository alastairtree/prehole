"""The command line: every feature as a one-liner."""

from __future__ import annotations


import sys


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        # Windows gives a pipe a legacy code page, which has no ◉ and few of anyone's names
        if (getattr(stream, "encoding", None) or "").lower() not in ("utf-8", "utf8"):
            reconfigure = getattr(stream, "reconfigure", None)
            if reconfigure:
                reconfigure(encoding="utf-8", errors="replace")

    from prehole.cli.app import app

    app(prog_name="prehole")

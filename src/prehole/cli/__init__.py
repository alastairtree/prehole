"""The command line: every feature as a one-liner."""

from __future__ import annotations


def main() -> None:
    from prehole.cli.app import app

    app(prog_name="prehole")

"""The terminal UI. See docs/developing/tui.md."""


def run() -> None:
    from prehole.tui.app import run as run_app

    run_app()

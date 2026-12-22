"""The terminal UI. See docs/developing/tui.md."""


def run(ready=lambda: None) -> None:
    """Open the UI. `ready` is called as the last thing before the screen is taken over."""
    import gc
    import os

    from prehole.tui import terminal

    terminal.prepare(os.environ)  # first: Textual reads it as it is imported
    # nothing loaded from here to the first frame is rubbish, and looking takes a tenth of the start
    gc.disable()  # PreholeApp._settle turns it on again
    from prehole.tui.app import run as run_app

    run_app(ready=ready)

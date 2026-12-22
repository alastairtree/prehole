"""The app: owns the supervisor, and hands its events to whatever screen is on top."""

from __future__ import annotations

import os
from typing import ClassVar

from textual.app import App
from textual.theme import Theme

from prehole import style
from prehole.engine.events import Event, EventKind
from prehole.engine.supervisor import Supervisor
from prehole.store import Store
from prehole.tui.base import DepthScreen, every
from prehole.tui.commands import ProxyCommands

THEME = Theme(
    name="prehole",
    dark=True,
    primary=style.AMBER,
    secondary=style.VIOLET,
    accent=style.AMBER,
    success=style.TEAL,
    warning=style.GOLD,
    error=style.ROSE,
    foreground=style.TEXT,
    background=style.BG,
    surface=style.BG,
    panel=style.PANEL,
    variables={
        "rim": style.RIM,
        "muted": style.MUTED,
        "border": style.AMBER,
        "border-blurred": style.RIM,
        "input-selection-background": f"{style.AMBER} 30%",
        "block-cursor-background": style.RIM,
        "block-cursor-foreground": style.TEXT,
        "block-cursor-text-style": "none",
        "block-cursor-blurred-background": style.PANEL,
        "scrollbar": style.RIM,
        "scrollbar-hover": style.MUTED,
        "scrollbar-active": style.AMBER,
        "scrollbar-background": style.BG,
        "scrollbar-background-hover": style.BG,
        "scrollbar-background-active": style.BG,
    },
)


class PreholeApp(App[None]):
    """Navigation (`dig`, `new_proxy`, ...) imports screens lazily, so the first frame is quick."""

    TITLE = "prehole"
    CSS_PATH = "prehole.tcss"
    ENABLE_COMMAND_PALETTE = True
    COMMANDS = {ProxyCommands}
    BINDINGS = [
        ("q", "quit", "quit"),
        ("question_mark", "guide", "all keys"),
        ("m", "motion", "motion on/off"),
        ("F", "field_notes", "field notes"),
    ]
    FPS: ClassVar[int] = 15

    def __init__(self, store: Store | None = None, *, supervisor: Supervisor | None = None) -> None:
        super().__init__()
        self.store = store or Store()
        self.supervisor = supervisor or Supervisor(self.store)
        self.motion = os.environ.get("PREHOLE_MOTION", "1") != "0" and (
            os.environ.get("TEXTUAL_ANIMATIONS", "") != "none"
        )
        self._waiting: list[Event] = []
        self.register_theme(THEME)

    def get_theme_variable_defaults(self) -> dict[str, str]:
        """So the stylesheet can use $rim and friends before the theme is chosen."""
        return dict(THEME.variables)

    async def on_mount(self) -> None:
        self.theme = "prehole"
        self.supervisor.bus.subscribe(self._waiting.append)
        await self.supervisor.start()
        every(self, 1 / self.FPS, self._deliver)
        from prehole.tui.surface import Surface

        await self.push_screen(Surface())

    def _deliver(self) -> None:
        if not self._waiting:
            return
        events, self._waiting[:] = list(self._waiting), []
        about_proxies = any(e.kind in (EventKind.PROXY, EventKind.TOKEN) for e in events)
        # every level of the dig keeps up, so climbing back up shows the present
        for screen in self.screen_stack:
            # one that is still being built reads the present when it is done
            if isinstance(screen, DepthScreen) and screen.is_mounted:
                screen.traffic(events)
                if about_proxies:
                    screen.refresh_bar()

    async def on_unmount(self) -> None:
        await self.supervisor.close()

    # -- shared by all screens ------------------------------------------------------------------

    def copy(self, text: str, what: str) -> None:
        """Copy to the clipboard and say so. `what` is e.g. "connection settings"."""
        self.copy_to_clipboard(text)
        self.notify(f"{what} copied", timeout=2)

    def found(self, key: str) -> None:
        """The person used a feature worth a field note (see notes.py)."""
        from prehole.tui.notes import find

        if note := find(self.store.home, key):
            self.notify(f"{note.glyph} {note.name}", title="field note", timeout=4)

    def action_motion(self) -> None:
        self.motion = not self.motion
        for screen in self.screen_stack:
            for widget in screen.query("Hole, Lane"):
                set_motion = getattr(widget, "set_motion", None)
                if set_motion:
                    set_motion(self.motion)
        self.notify("motion on" if self.motion else "motion off", timeout=2)
        self.found("motion")

    # -- navigation -----------------------------------------------------------------------------

    def dig(self, slug: str, tab: str = "traffic") -> None:
        from prehole.tui.dig import Dig

        self.push_screen(Dig(slug, tab))

    def inspect(self, slug: str, exchange: object) -> None:
        """Open one exchange (an Exchange, or a HAR entry dict from the logs)."""
        from prehole.tui.request import Request

        self.push_screen(Request(slug, exchange))

    def new_proxy(self) -> None:
        from prehole.tui.wizard import Wizard

        self.push_screen(Wizard())

    def sign_in(self, slug: str) -> None:
        from prehole.tui.dialogs import SignIn

        self.push_screen(SignIn(slug))

    def action_guide(self) -> None:
        from prehole.tui.guide import Guide

        self.push_screen(Guide())

    def action_field_notes(self) -> None:
        from prehole.tui.notes import FieldNotes

        self.push_screen(FieldNotes())


def run(store: Store | None = None) -> None:
    PreholeApp(store).run()

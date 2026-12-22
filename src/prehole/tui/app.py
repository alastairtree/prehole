"""The app: owns the supervisor, and hands its events to whatever screen is on top."""

from __future__ import annotations

import asyncio
import gc
import inspect
import os
import sys
from importlib import import_module
from typing import ClassVar

from textual import timer as textual_timer
from textual.app import App
from textual.message_pump import MessagePump
from textual.screen import Screen
from textual.theme import Theme

from prehole import style
from prehole.engine.events import Event, EventKind
from prehole.engine.supervisor import Supervisor
from prehole.store import Store
from prehole.tui.base import DepthScreen, every
from prehole.tui.commands import ProxyCommands
from prehole.tui.traffic import clean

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


if sys.platform == "win32":
    # Textual's own sleep holds a pool thread for every timer there, and one more to cancel it:
    # with many timers, looking up a host waits for them, and quitting could hang for ever
    textual_timer.sleep = asyncio.sleep


async def _handled(node: MessagePump) -> None:
    """Wait until a node has dealt with everything sent to it so far."""
    done = asyncio.Event()
    if node.call_later(done.set):
        await asyncio.wait_for(done.wait(), 5)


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
        self._asking: Screen | None = None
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
        self.call_after_refresh(self._settle)

    def _settle(self) -> None:
        """Get the slow things over with while there is no traffic to hold up."""
        for name in ("dig", "request", "wizard"):
            import_module(f"prehole.tui.{name}")
        # what is loaded by now stays, and going through all of it stalled requests for 100 ms
        gc.collect()
        gc.freeze()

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

    def catch_up(self) -> None:
        """Hand the screens the news still waiting, before they are drawn afresh."""
        self._deliver()

    async def on_unmount(self) -> None:
        gc.unfreeze()
        await self.supervisor.close()

    # -- leaving --------------------------------------------------------------------------------

    async def action_quit(self) -> None:
        """Quit once what is being edited has been saved, or the person says to lose it."""
        if self.screen is self._asking:  # asked already: quitting again means it
            self.exit()
            return
        # a worker: the fields that save need the app's messages to keep moving
        self.run_worker(self._leave(), group="quit", exclusive=True, exit_on_error=False)

    async def _leave(self) -> None:
        from prehole.tui.dialogs import Confirm

        screen, focused = self.screen, self.screen.focused
        try:
            problem = await self._save_all()
        except Exception as error:  # never leave a person unable to quit
            problem = str(error) or type(error).__name__
        if problem is None:
            self.exit()
            return

        def answered(yes: bool | None) -> None:
            if yes:
                self.exit()
            elif focused is not None and focused.is_attached:
                screen.set_focus(focused)

        self._asking = Confirm("leave without saving?", clean(problem), "quit anyway")
        self.push_screen(self._asking, answered)

    async def _save_all(self) -> str | None:
        """Move the focus off every field, then ask each tab what it could not save."""
        for screen in list(self.screen_stack):
            await self._leave_field(screen)
        for screen in list(self.screen_stack):
            for pane in screen.query("TabPane"):
                for tab in pane.children:
                    if save := getattr(tab, "save_pending", None):
                        problem = save()
                        if inspect.isawaitable(problem):
                            problem = await problem
                        if problem:
                            return problem
        return None

    async def _leave_field(self, screen: Screen) -> None:
        focused = screen.focused
        if focused is None:
            return
        above = [node for node in focused.ancestors if node is not self]
        screen.set_focus(None)
        # twice for the widget itself: its blur sends on the message that its parents act on
        for node in (focused, focused, *above):
            await _handled(node)

    # -- shared by all screens ------------------------------------------------------------------

    def copy(self, text: str, what: str) -> None:
        """Copy to the clipboard and say so. `what` is e.g. "connection settings"."""
        self.copy_to_clipboard(text)
        self.notify(f"{clean(what)} copied", timeout=2, markup=False)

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

        digs = [s for s in self.screen_stack if isinstance(s, Dig)]
        level = next((s for s in digs if s.slug == slug), None)
        # one proxy at a time: climb to the level that is open, or out of another proxy's
        while self.screen is not level and any(s in self.screen_stack for s in digs):
            self.pop_screen()
        if level is None:
            self.push_screen(Dig(slug, tab))
        else:
            level.action_tab(tab)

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

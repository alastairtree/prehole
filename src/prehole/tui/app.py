"""The app: owns the supervisor, and hands its events to whatever screen is on top."""

from __future__ import annotations

import asyncio
import gc
import inspect
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from importlib import import_module
from typing import Any, ClassVar

from textual import events
from textual import timer as textual_timer
from textual.app import App
from textual.await_complete import AwaitComplete
from textual.filter import LineFilter
from textual.message_pump import MessagePump
from textual.screen import Screen
from textual.theme import Theme
from textual.widgets import Input, TextArea

from prehole import DOCS_URL, style
from prehole.clipboard import SystemClipboard
from prehole.engine.events import Event, EventKind
from prehole.engine.supervisor import Supervisor
from prehole.store import Store
from prehole.tui.base import DepthScreen, every
from prehole.tui.commands import ProxyCommands
from prehole.tui.traffic import clean
from prehole.tui.tunnel import Ask, Asker
from prehole.tui.xterm import DarkGreys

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
        "bar": style.BAR,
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


# these take the terminal over, and wait for the person there
_TEXT_BROWSERS = ("elinks", "links", "links2", "lynx", "w3m", "www-browser")
# run apart from us: whatever the browser prints must not land on the screen, on any system
_OPENER = """
import os, sys, webbrowser
browser = webbrowser.get()
if os.path.basename(getattr(browser, "name", "") or "") in sys.argv[1:]:
    sys.exit(1)
sys.exit(not browser.open(sys.stdin.read()))
"""


def browse(url: str, wait: float = 5) -> bool:
    """Open a page in a browser that leaves the terminal alone; False if there is none. Blocks."""
    try:
        opener = subprocess.Popen(  # noqa: S603
            [sys.executable, "-I", "-c", _OPENER, *_TEXT_BROWSERS],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        opener.communicate(url.encode(), timeout=wait)
    except subprocess.TimeoutExpired:  # a browser that stays until it is closed
        threading.Thread(target=opener.wait, daemon=True).start()
        return True
    except OSError:
        return False
    return opener.returncode == 0


async def _handled(node: MessagePump) -> None:
    """Wait until a node has dealt with everything sent to it so far."""
    done = asyncio.Event()
    if node.call_later(done.set):
        await asyncio.wait_for(done.wait(), 5)


class PreholeApp(App[None]):
    """Navigation (`dig`, `new_proxy`, ...) imports screens lazily, so the first frame is quick."""

    TITLE = "prehole"
    OSC_MODEST = 100_000  # bytes a terminal can be trusted to copy when asked
    OSC_MOST = 10_000_000  # and more than this would only choke it
    CSS_PATH = "prehole.tcss"
    ENABLE_COMMAND_PALETTE = True
    COMMANDS = {ProxyCommands}
    BINDINGS = [
        ("q", "quit", "quit"),
        ("question_mark", "guide", "all keys"),
        ("m", "motion", "motion on/off"),
        ("F", "exploration_guide", "exploration guide"),
        ("w", "where_am_i", "where am i"),
        ("D", "docs", "open the docs"),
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
        self._greys = DarkGreys()
        self._climbing = False
        self.typed_at = 0.0  # when a field was last typed in, and not yet left with enter or tab
        self.asker = Asker(self)
        # None until the app runs on a real terminal: a headless one leaves the clipboard alone
        self.system_clipboard: SystemClipboard | None = None
        self._copying = asyncio.Lock()
        self._copies = 0
        self.register_theme(THEME)

    def get_line_filters(self) -> Sequence[LineFilter]:
        filters = super().get_line_filters()
        if self.console.color_system == "256":
            return [*filters, self._greys]
        return filters

    def get_theme_variable_defaults(self) -> dict[str, str]:
        """So the stylesheet can use $rim and friends before the theme is chosen."""
        return dict(THEME.variables)

    async def on_mount(self) -> None:
        self.theme = "prehole"
        if not self.is_headless:
            self.system_clipboard = SystemClipboard()
        self.supervisor.bus.subscribe(self._waiting.append)
        self.supervisor.tunnels.asker = self.asker  # before any tunnel starts
        await self.supervisor.start()
        every(self, 1 / self.FPS, self._deliver)
        from prehole.tui.surface import Surface

        await self.push_screen(Surface())
        self.asker.ready.set()
        # after the first frame is on its way to the terminal, which importing would hold up
        self.set_timer(0.2, self._settle)

    def _settle(self) -> None:
        """Get the slow things over with while there is no traffic to hold up."""
        for name in ("dig", "request", "wizard"):
            import_module(f"prehole.tui.{name}")
        # what is loaded by now stays, and going through all of it stalled requests for 100 ms
        gc.collect()
        gc.freeze()
        gc.enable()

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
        gc.enable()
        gc.unfreeze()
        if self.system_clipboard is not None:
            self.system_clipboard.close()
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
            if problem := await self._unsaved(screen):
                return problem
        return None

    async def _unsaved(self, screen: Screen) -> str | None:
        """Ask a screen and its tabs to save; what one of them could not, if anything."""
        tabs = [tab for pane in screen.query("TabPane") for tab in pane.children]
        for holder in (screen, *tabs):
            if save := getattr(holder, "save_pending", None):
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

    def copy_to_clipboard(self, text: str, told: Callable[[bool], None] | None = None) -> None:
        """Copy by the system's own clipboard, else by asking the terminal.

        `told` hears which: True when the system's clipboard took it.
        """
        self._clipboard = text  # at once, whatever becomes of the rest
        self._copies += 1
        system = self.system_clipboard
        if system is None or not system.reachable:
            self._ask_the_terminal(text)
            if told:
                told(False)
            return
        self.run_worker(
            self._copy_out(system, text, self._copies, told), group="copy", exit_on_error=False
        )

    async def _copy_out(
        self,
        system: SystemClipboard,
        text: str,
        turn: int,
        told: Callable[[bool], None] | None,
    ) -> None:
        async with self._copying:  # in turn, so that a later copy ends up on top
            if turn != self._copies:
                return
            took = await asyncio.to_thread(system.put, text)
        if turn != self._copies:
            return
        if not took:
            self._ask_the_terminal(text)
        if told:
            told(took)

    def _ask_the_terminal(self, text: str) -> None:
        if len(text) <= self.OSC_MOST:
            super().copy_to_clipboard(text)

    def copy(self, text: str, what: str, *, more: str = "", if_refused: str = "") -> None:
        """Copy to the clipboard and say so. `what` is e.g. "connection settings".

        `more` follows what is said; `if_refused` is what else to do should the terminal not take
        something large.
        """
        large = len(text.encode("utf-8", "replace")) > self.OSC_MODEST

        def told(system: bool) -> None:
            said = f"{clean(what)} copied{more}"
            if not system and len(text) > self.OSC_MOST:
                said = f"not copied: {clean(what)} is more than a terminal can take"
                said += f". {if_refused}" if if_refused else ""
            elif not system and large:
                said = f"{clean(what)} handed to the terminal, which may refuse that much{more}"
                said += f". {if_refused}" if if_refused else ""
            self.notify(said, timeout=6 if more or (large and not system) else 2, markup=False)

        self.copy_to_clipboard(text, told)

    def found(self, key: str) -> None:
        """The person used a feature the exploration guide has a find for."""
        from prehole.tui.exploration import find

        if new := find(self.store.home, key):
            title = "prehole exploration guide"
            self.notify(f"{new.glyph} {new.name}", title=title, timeout=4)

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

    async def on_event(self, event: events.Event) -> None:
        # a question must not take the keyboard from someone in the middle of typing
        if (
            isinstance(event, events.Key | events.Paste)
            and not event.is_forwarded
            and isinstance(self.focused, Input | TextArea)
        ):
            done = isinstance(event, events.Key) and event.key in ("enter", "tab", "escape")
            self.typed_at = 0.0 if done else time.monotonic()
        await super().on_event(event)

    def push_screen(self, screen: Any, *args: Any, **kwargs: Any) -> Any:
        """Open a screen. Going elsewhere from a tunnel's question answers it "not now"."""
        # a question under another screen could not be seen, answered or taken away
        if self.screen_stack and isinstance(self.screen, Ask) and screen is not self.screen:
            self.screen.dismiss(None)
        return super().push_screen(screen, *args, **kwargs)

    def pop_screen(self) -> AwaitComplete:
        """Take the top screen away; a dialog that is still asking is answered with no."""
        screen = self.screen
        # without an answer, whoever waits for one would wait for ever
        if getattr(screen, "answered", None) is False:
            return screen.dismiss(None)
        return super().pop_screen()

    def climb_to(self, level: Screen) -> None:
        """Climb back up to a level that is open, saving on the way as leaving by esc does."""
        if self._climbing or level not in self.screen_stack:
            return
        self._climbing = True
        stack = self.screen_stack
        leaving = stack[stack.index(level) + 1 :]
        # a worker: the fields that save need the app's messages to keep moving
        self.run_worker(self._climb_to(leaving), group="climb", exit_on_error=False)

    async def _climb_to(self, leaving: list[Screen]) -> None:
        from prehole.tui.dialogs import Confirm

        try:
            # only what was open at the time: anything newer was opened by someone on arriving
            while (top := self.screen) in leaving:
                if isinstance(top, DepthScreen):
                    focused = top.focused
                    try:
                        await self._leave_field(top)
                        problem = await self._unsaved(top)
                    except Exception as error:  # never leave a person unable to climb
                        # not its text, which may quote what was typed
                        problem = f"it could not be saved: {type(error).__name__}"
                    if problem:
                        yes = await self.push_screen_wait(
                            Confirm("leave without saving?", clean(problem), "leave it")
                        )
                        if yes is False and focused is not None and focused.is_attached:
                            top.set_focus(focused)  # back to what needs seeing to
                        if not yes:
                            return
                await self.pop_screen()
        finally:
            self._climbing = False

    def action_where_am_i(self) -> None:
        from prehole.tui.where import WhereAmI

        if isinstance(self.screen, DepthScreen):  # not over a dialog that wants an answer
            self.push_screen(WhereAmI())

    def action_docs(self) -> None:
        """Open the guides in a browser."""
        self.show_page(DOCS_URL)

    def show_page(self, url: str) -> None:
        """Open a page, or copy its address where there is no browser to open it."""
        self.run_worker(self._show_page(url), group="browse", exit_on_error=False)

    async def _show_page(self, url: str) -> None:
        # off the loop: starting a browser can take seconds
        if await asyncio.to_thread(browse, url):
            title = "opening in your browser"
        else:
            self.copy_to_clipboard(url)
            title = "no browser here, so copied"
        # It wraps. Without the scheme no terminal takes a row of it for the whole address, and
        # each row is a link to all of it where the terminal knows links.
        self.notify(f'[link="{url}"]{url.partition("://")[2]}[/link]', title=title, timeout=8)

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

    def action_exploration_guide(self) -> None:
        from prehole.tui.exploration import ExplorationGuide

        self.push_screen(ExplorationGuide())


def run(store: Store | None = None, *, ready: Callable[[], None] = lambda: None) -> None:
    app = PreholeApp(store)
    ready()
    app.run()

"""The dialog that saves a body to a file, from memory or by sending the request again."""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from typing import ClassVar

import aiohttp
from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal
from textual.widgets import Button, Input, Static
from textual.worker import Worker

from prehole import style
from prehole.save import Draft, free_path
from prehole.tui.dialogs import Confirm, Dialog, LongInput, hints
from prehole.tui.traffic import clean

Again = Callable[[], AbstractAsyncContextManager[aiohttp.ClientResponse]]


def tilde(path: Path) -> str:
    """The path as a person would write it."""
    try:
        return str(Path("~") / path.relative_to(Path.home()))
    except (ValueError, RuntimeError):
        return str(path)


class SaveAs(Dialog[str]):
    """Where to save it. The answer is what to say once it is there."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "dismiss_no", "close"),
        Binding("up", "app.focus_previous", "previous", show=False),
        Binding("down", "app.focus_next", "next", show=False),
        Binding("left", "app.focus_previous", "previous", show=False),
        Binding("right", "app.focus_next", "next", show=False),
    ]
    DEFAULT_CSS = """
    SaveAs #again-row { align-horizontal: right; }
    """

    def __init__(
        self,
        what: str,
        path: Path,
        data: bytes,
        *,
        warning: str = "",
        again: Again | None = None,
    ) -> None:
        super().__init__()
        self.what = what
        self.start = path
        self.data = data
        self.warning = warning
        self.again = again
        self.fetched = False  # saved by sending again, so whole
        self._worker: Worker | None = None
        self._sending = False  # only that can be stopped part way

    def title_text(self) -> str:
        return f"save the {self.what}"

    def contents(self) -> ComposeResult:
        if self.warning:
            yield Static(Text(self.warning, style.GOLD))
        yield LongInput(tilde(self.start), id="path", select_on_focus=False)
        yield Static(id="said")
        with Horizontal(classes="buttons"):
            yield Button("cancel", id="no", compact=True)
            yield Button("save", id="save", compact=True)
        if self.again:
            with Horizontal(classes="buttons", id="again-row"):
                yield Button("send it again and save all of it", id="again", compact=True)
        yield Static(hints(("enter", "save"), ("esc", "close")), classes="hints")

    def opened(self) -> None:
        self.query_one("#path", Input).focus()

    @property
    def busy(self) -> bool:
        return self._worker is not None and not self._worker.is_finished

    def action_dismiss_no(self) -> None:
        if self._worker is not None and self.busy:
            if not self._sending:
                return  # writing from memory is soon done, and cannot be taken back
            self._worker.cancel()  # which removes what was written so far
            self._worker = None
            self._say("stopped: nothing saved", style.GOLD)
            return
        self.dismiss(None)

    def _say(self, message: str, colour: str = style.ROSE) -> None:
        self.query_one("#said", Static).update(Text(clean(message), colour))

    @on(Input.Submitted, "#path")
    @on(Button.Pressed, "#save")
    def _from_memory(self) -> None:
        self._begin(again=False)

    @on(Button.Pressed, "#again")
    def _by_asking_again(self) -> None:
        self._begin(again=True)

    @on(Button.Pressed, "#no")
    def _no(self) -> None:
        self.action_dismiss_no()

    def _begin(self, *, again: bool, overwrite: bool = False) -> None:
        if self.busy:
            return
        typed = self.query_one("#path", Input).value.strip()
        try:
            if not typed:
                raise ValueError("say where to save it")
            path = Path(typed).expanduser().absolute()
            if path.is_dir():
                raise ValueError("that is a folder: add a file name")
            if path.is_symlink():
                path = path.resolve()  # what it leads to, and not the link, is written
            if path.exists() and not path.is_file():
                raise ValueError("that is not an ordinary file")
            if not path.parent.is_dir():
                raise ValueError(f"there is no folder {tilde(path.parent)}")
            there = os.path.lexists(path)
        except (OSError, ValueError, RuntimeError) as error:
            self._say(getattr(error, "strerror", None) or str(error))
            return
        if there and not overwrite:
            self._ask(path, again)
            return
        self._sending = again
        save = self._fetch if again else self._write
        self._worker = save(path, overwrite)

    def _ask(self, path: Path, again: bool) -> None:
        def answer(sure: bool | None) -> None:
            if sure and self.is_attached:
                self._begin(again=again, overwrite=True)

        detail = f"{tilde(path)} exists already."
        self.app.push_screen(Confirm("overwrite it?", detail, "overwrite"), answer)

    @work(group="save", exit_on_error=False)
    async def _write(self, path: Path, overwrite: bool) -> None:
        def write() -> int:
            with Draft(path) as draft:
                draft.write(self.data)
                draft.keep(overwrite=overwrite)
            return len(self.data)

        self._say("saving…", style.MUTED)
        try:
            size = await asyncio.to_thread(write)
        except FileExistsError:  # it appeared meanwhile
            self._say("")
            self._ask(path, again=False)
            return
        except (OSError, ValueError) as error:
            self._say(f"not saved: {getattr(error, 'strerror', None) or error}")
            return
        self._done(path, size)

    def _done(self, path: Path, size: int) -> None:
        message = f"{self.what} saved to {tilde(path)}, {style.human_bytes(size)}"
        if self.app.screen is self:
            self.dismiss(message)
        else:  # a question has come up over this: it cannot be closed from under it
            self._say(message, style.TEAL)

    @work(group="save", exit_on_error=False)
    async def _fetch(self, path: Path, overwrite: bool) -> None:
        assert self.again is not None  # noqa: S101
        self._say("sending it again… esc stops it", style.MUTED)
        try:
            async with self.again() as response:
                if not 200 <= response.status < 300:
                    self._say(f"the answer was {response.status}: nothing saved")
                    return
                # the length of a compressed body says nothing of what will be written
                whole = None
                if not response.headers.get("Content-Encoding"):
                    whole = response.content_length
                of = f" of {style.human_bytes(whole)}" if whole else ""
                size, shown = 0, 0.0
                with Draft(path) as draft:
                    async for chunk in response.content.iter_chunked(256 * 1024):
                        await asyncio.to_thread(draft.write, chunk)
                        size += len(chunk)
                        if time.monotonic() - shown > 0.1:
                            shown = time.monotonic()
                            got = style.human_bytes(size)
                            self._say(f"{got}{of} · esc stops it", style.MUTED)
                    try:
                        draft.keep(overwrite=overwrite)
                    except FileExistsError:  # it appeared meanwhile: lose neither
                        draft.path = path = free_path(path.parent, path.name)
                        draft.keep()
        except (TimeoutError, aiohttp.ClientError, OSError, ValueError) as error:
            why = getattr(error, "strerror", None) or type(error).__name__
            if isinstance(error, ValueError):
                why = str(error)
            self._say(f"not saved: {why}")
            return
        self.fetched = True
        self._done(path, size)

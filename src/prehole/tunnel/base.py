"""What every kind of tunnel does: connect, stay connected, and say where it stands."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import ssl
import time
from abc import ABC, abstractmethod
from collections.abc import Callable

from prehole.via import Via

from .errors import TunnelError, clean
from .questions import Need, TunnelState, TunnelStatus

Factory = Callable[[], asyncio.BaseProtocol]
Connection = tuple[asyncio.Transport, asyncio.BaseProtocol]


class NeedsPerson(Exception):
    """Trying again would not help, or could lock an account: a person must act first."""

    def __init__(self, need: Need, detail: str, *, terminal: bool = False) -> None:
        super().__init__(detail)
        self.need = need
        self.detail = detail
        self.terminal = terminal  # only the prehole that is running can be given the answer


class LinkLost(Exception):
    """The connection under a new channel went before the channel was made."""


class Link(ABC):
    """One working connection to the far side."""

    latency_ms: float | None = None

    @abstractmethod
    async def open(
        self,
        host: str,
        port: int,
        factory: Factory,
        context: ssl.SSLContext | None,
        server_hostname: str | None,
    ) -> Connection:
        """A connection made by the far side; `TunnelError` or `LinkLost`."""

    def doubt(self) -> None:
        """Something took too long: find out whether the connection is still there."""
        return  # a kind of link with nothing to check has nothing to do

    @abstractmethod
    async def watch(self) -> None:
        """Return when the connection is no longer usable."""

    @property
    @abstractmethod
    def lost(self) -> bool: ...

    @abstractmethod
    async def close(self) -> None: ...


async def attach(
    transport: asyncio.Transport,
    factory: Factory,
    context: ssl.SSLContext | None,
    server_hostname: str | None,
) -> Connection:
    """Put a protocol, and TLS if asked for, on a transport that is already connected."""
    protocol = factory()
    if context is None:
        transport.set_protocol(protocol)
        protocol.connection_made(transport)
        transport.resume_reading()
        return transport, protocol
    # TLS runs from here to the backend: whatever carries it sees only ciphertext
    try:
        secured = await asyncio.get_running_loop().start_tls(
            transport, protocol, context, server_hostname=server_hostname
        )
    except BaseException:
        transport.abort()
        raise
    assert secured is not None  # noqa: S101
    protocol.connection_made(secured)
    return secured, protocol


def far_name(host: str) -> str:
    """The name to ask the far side for: `x.localhost` means its loopback, whatever it is."""
    name = host.strip("[]").rstrip(".")
    return "localhost" if name.lower().endswith(".localhost") else name


class Tunnel(ABC):
    """One way out, shared by every proxy that goes the same way."""

    backoff: tuple[float, ...] = (1, 2, 5, 10, 30)
    min_gap = 1.0  # between attempts, however many requests are asking
    look = 1.0  # how often the files are looked at while a person is needed
    stable = 30.0  # up for this long, a connection starts the backoff afresh

    def __init__(self, via: Via, on_change: Callable[[], None]) -> None:
        self.via = via
        self.status = TunnelStatus(TunnelState.CLOSED, via.label, via.host)
        self.breaks = 0  # how many times an open connection was lost
        self.terminal_only = False  # see NeedsPerson.terminal
        self._fresh = False  # a person asked for the next attempt
        self._on_change = on_change
        self._link: Link | None = None
        self._task: asyncio.Task | None = None
        self._changed = asyncio.Event()
        self._poke = asyncio.Event()  # a request is waiting
        self._acted = asyncio.Event()  # a person did something
        self._attempted = float("-inf")
        self._failed = ""  # why the last attempt did, while the next is being made

    @abstractmethod
    async def _connect(self) -> Link:
        """Make the connection; `NeedsPerson` when trying again would not help."""

    def _mended(self) -> bool:
        """Whether the files show that a person has dealt with what stopped the tunnel."""
        return False

    def _reason(self, error: Exception) -> str:
        if isinstance(error, TimeoutError):
            return f"{self.via.host} did not answer in time"
        if isinstance(error, OSError) and error.strerror:
            # asyncio's own words for a failed connect name the address twice
            why = os.strerror(error.errno) if error.errno and error.errno > 0 else error.strerror
            return f"cannot connect to {self.via.host}: {clean(why)}"
        return f"cannot connect to {self.via.host}: {clean(error) or type(error).__name__}"

    def _set(
        self,
        state: TunnelState,
        detail: str = "",
        need: Need = Need.NOTHING,
        latency_ms: float | None = None,
    ) -> None:
        if state is TunnelState.BROKEN:
            self._failed = detail
        elif state is TunnelState.OPEN:
            self._failed = ""
        old = self.status
        if (old.state, old.detail, old.need) == (state, detail, need):
            return
        since = old.since if old.state is state else time.time()
        self.status = TunnelStatus(
            state, self.via.label, self.via.host, since, detail, latency_ms, need
        )
        changed, self._changed = self._changed, asyncio.Event()
        changed.set()
        self._on_change()

    def note(self, detail: str) -> None:
        """Say what a connection that is being made is waiting for."""
        if self.status.state is TunnelState.CONNECTING:
            self._set(TunnelState.CONNECTING, detail)

    def start(self) -> None:
        """Connect in the background, unless that is already happening."""
        if self._task is None or self._task.done():
            self._set(TunnelState.CONNECTING)
            self._task = asyncio.create_task(self._run())

    def retry(self) -> None:
        """A person has acted: try again now, forgetting what was refused before."""
        idle = self._task is None or self._task.done()
        if idle or self.status.state in (TunnelState.NEEDS_YOU, TunnelState.BROKEN):
            self._fresh = True
        self.wake()

    def wake(self) -> None:
        """Something has changed, such as a saved secret: try again now."""
        if self._task is None or self._task.done():
            self.start()
            return
        if self.status.state in (TunnelState.NEEDS_YOU, TunnelState.BROKEN):
            self._set(TunnelState.CONNECTING)
            self._acted.set()
            self._poke.set()

    async def settled(self) -> TunnelStatus:
        """Wait for the attempt that is under way to come to something."""
        while self.status.state is TunnelState.CONNECTING:
            await self._changed.wait()
        return self.status

    async def _run(self) -> None:
        failures = 0
        while True:
            self._set(TunnelState.CONNECTING)
            self._poke.clear()
            self._acted.clear()
            self._attempted = time.monotonic()
            try:
                link = await self._connect()
            except NeedsPerson as needs:
                self.terminal_only = needs.terminal
                self._set(TunnelState.NEEDS_YOU, needs.detail, needs.need)
                await self._wait_for_person()
                failures = 0
                continue
            except Exception as error:
                self._set(TunnelState.BROKEN, self._reason(error))
                await self._rest(self.backoff[min(failures, len(self.backoff) - 1)])
                failures += 1
                continue
            self._link = link
            opened = time.monotonic()
            self._set(TunnelState.OPEN, latency_ms=link.latency_ms)
            try:
                await link.watch()
            except Exception as error:  # watching must never end the tunnel for good
                logging.getLogger("prehole.tunnel").debug("watch: %s", type(error).__name__)
            finally:
                self._link = None
                await link.close()
            self.breaks += 1
            self._set(TunnelState.BROKEN, f"the connection to {self.via.host} was lost")
            # a server that hangs up as soon as it has let you in is backed off from too
            if time.monotonic() - opened >= self.stable:
                failures = 0
            await self._rest(self.backoff[min(failures, len(self.backoff) - 1)])
            failures += 1

    async def _rest(self, delay: float) -> None:
        """Wait before trying again, though not for long when a request is waiting."""
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(delay):
                await self._poke.wait()
        if (early := self._attempted + self.min_gap - time.monotonic()) > 0:
            await asyncio.sleep(early)

    async def _wait_for_person(self) -> None:
        while not self._acted.is_set():
            if self._mended():
                return
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(self.look):
                    await self._acted.wait()

    async def open(
        self,
        host: str,
        port: int,
        factory: Factory,
        context: ssl.SSLContext | None,
        server_hostname: str | None,
        wait: float,
    ) -> Connection:
        """A connection from the far side, waiting up to `wait` seconds for the tunnel."""
        self.start()
        try:
            async with asyncio.timeout(wait) as limit:
                while True:
                    state, changed = self.status.state, self._changed
                    if state is TunnelState.NEEDS_YOU:
                        raise TunnelError(self._down(self.status.detail))
                    if state is TunnelState.CLOSED:
                        raise TunnelError(self._down("it has been closed"))
                    link = self._link
                    if state is TunnelState.OPEN and link is not None and not link.lost:
                        # the backend's own time starts here
                        limit.reschedule(asyncio.get_running_loop().time() + wait)
                        try:
                            return await link.open(
                                far_name(host), port, factory, context, server_hostname
                            )
                        except LinkLost:
                            pass  # nothing was sent: wait for the next connection
                    elif state is TunnelState.BROKEN:
                        self._poke.set()
                    await changed.wait()
        except TimeoutError:
            link = self._link
            if link is not None and not link.lost:
                link.doubt()
                raise TunnelError(
                    f"{self.via.host} did not answer about {host}:{port} in time",
                    "backend_unreachable",
                ) from None
            raise TunnelError(
                self._down(self.status.detail or self._failed or "still connecting")
            ) from None

    def _down(self, why: str) -> str:
        return f"the ssh tunnel to {self.via.host} is not up: {why}"

    async def close(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self._link = None
        self._set(TunnelState.CLOSED)

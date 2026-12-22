"""The tunnels of one supervisor: one per destination, shared, closed when nobody uses it."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace

from prehole.paths import Home
from prehole.profile import Tunnel as TunnelSettings
from prehole.via import parse_via

from .base import Connection, Factory, Tunnel
from .errors import TunnelError
from .questions import Answer, Asker, Need, Question, TunnelState, TunnelStatus

_Key = tuple[str, str, str]
Listener = Callable[[TunnelStatus], None]
_quiet = logging.getLogger("prehole.tunnel")


def advice(tunnel: Tunnel, slug: str) -> str:
    """What to run, for a tunnel that needs a person."""
    command = f"run prehole tunnel {slug}"
    if tunnel.terminal_only:
        return (
            f"{command} to check it; what it asks for cannot be passed to a prehole that is "
            f"running, so start it in a terminal: prehole up {slug}"
        )
    if tunnel.status.need in (Need.PASSWORD, Need.PASSPHRASE):
        return f"{command} and say yes to keeping it"
    return command


def _no_secrets() -> Mapping[str, str]:
    return {}


@dataclass(eq=False)
class Lease:
    """One proxy's (or command's) use of a tunnel. It is the route its connections take."""

    pool: TunnelPool
    key: _Key
    tunnel: Tunnel
    slug: str
    connect_timeout: float
    secrets: Callable[[], Mapping[str, str]]
    save: Callable[[str, str], None] | None
    listener: Listener | None
    released: bool = False

    def start(self) -> None:
        """Connect in the background."""
        if not self.released:
            self.tunnel.start()

    async def open(
        self,
        host: str,
        port: int,
        factory: Factory,
        context: ssl.SSLContext | None,
        server_hostname: str | None,
    ) -> Connection:
        if self.released:  # nobody would close what this opened
            raise TunnelError(f"the tunnel to {self.tunnel.via.host} has been closed")
        try:
            return await self.tunnel.open(
                host, port, factory, context, server_hostname, self.connect_timeout
            )
        except TunnelError as error:
            if self.tunnel.status.state is not TunnelState.NEEDS_YOU:
                raise
            said = advice(self.tunnel, self.slug)
            raise TunnelError(f"{error.message}: {said}", error.code) from None

    @property
    def status(self) -> TunnelStatus:
        status = self.tunnel.status
        if status.state is TunnelState.NEEDS_YOU and status.need is Need.CHANGED_KEY:
            return status
        if status.state is TunnelState.NEEDS_YOU:
            said = advice(self.tunnel, self.slug)
            return replace(status, detail=f"{status.detail} ({said})")
        return status

    async def ready(self) -> TunnelStatus:
        """Start, and wait for the attempt under way to come to something."""
        self.start()
        await self.tunnel.settled()
        return self.status

    def retry(self) -> None:
        """A person has acted (added a key, fixed a file): try again now.

        What a server refused before is sent again, so call this only for a person.
        """
        self.tunnel.retry()

    def wake(self) -> None:
        """A saved secret or setting changed: try again, still holding back what was refused."""
        self.tunnel.wake()

    def mark(self) -> int:
        return self.tunnel.breaks

    def broke_since(self, mark: int) -> bool:
        """Whether the connection was lost after `mark()`, so a failure can be blamed on it."""
        link = self.tunnel._link
        return self.tunnel.breaks != mark or (link is not None and link.lost)

    async def release(self) -> None:
        await self.pool._release(self)

    def another(self) -> Lease:
        """A second hold on the same tunnel, to keep it open while this one is replaced."""
        twin = replace(self, listener=None, released=False)
        self.pool._leases.setdefault(self.key, []).append(twin)
        return twin


class _Holders:
    """What one shared tunnel knows of those who use it."""

    def __init__(self, pool: TunnelPool, key: _Key) -> None:
        self.pool = pool
        self.key = key

    @property
    def leases(self) -> list[Lease]:
        return self.pool._leases.get(self.key, [])

    @property
    def can_ask(self) -> bool:
        return self.pool.asker is not None

    async def ask(self, question: Question) -> Answer | None:
        asker = self.pool.asker
        if asker is None:
            return None
        slug = next((lease.slug for lease in self.leases), "")
        keeps = question.can_remember and any(lease.save for lease in self.leases)
        async with self.pool._asking:  # one question at a time
            if self.pool.asker is not asker:  # stopped while we waited our turn
                return None
            asking = asyncio.ensure_future(
                asker(replace(question, profile=slug, can_remember=keeps))
            )
            self.pool._open.add(asking)
            try:
                return await asking
            except asyncio.CancelledError:
                if asking not in self.pool._stopped:
                    raise
                return None  # by `stop_asking`: the same as "not now"
            except Exception as error:  # a broken asker must not stop the tunnel for good
                _quiet.warning("could not ask: %s", type(error).__name__)
                return None
            finally:
                self.pool._open.discard(asking)
                self.pool._stopped.discard(asking)

    @property
    def host_keys(self) -> asyncio.Lock:
        return self.pool._host_keys

    def secrets(self) -> Mapping[str, str]:
        found: dict[str, str] = {}
        for lease in self.leases:
            found = {**lease.secrets(), **found}
        return found

    def save(self, name: str, value: str) -> None:
        for lease in self.leases:
            if lease.save:
                try:
                    lease.save(name, value)
                except Exception as error:  # the tunnel is open: only the keeping failed
                    _quiet.warning("could not save %s: %s", name, type(error).__name__)
                return


class TunnelPool:
    """Set `asker` to let tunnels ask a person things; without it they say what they need."""

    def __init__(self, asker: Asker | None = None) -> None:
        self.asker = asker
        self._tunnels: dict[_Key, Tunnel] = {}
        self._leases: dict[_Key, list[Lease]] = {}
        self._asking = asyncio.Lock()
        self._host_keys = asyncio.Lock()  # one new machine is asked about once
        self._open: set[asyncio.Future] = set()  # questions waiting for an answer
        self._stopped: set[asyncio.Future] = set()

    def stop_asking(self) -> None:
        """Ask nothing more, and withdraw what is being asked: someone else has the terminal."""
        self.asker = None
        for asking in self._open:
            self._stopped.add(asking)
            asking.cancel()

    def lease(
        self,
        settings: TunnelSettings,
        home: Home,
        *,
        slug: str,
        connect_timeout: float = 30,
        secrets: Callable[[], Mapping[str, str]] = _no_secrets,
        save: Callable[[str, str], None] | None = None,
        listener: Listener | None = None,
    ) -> Lease:
        """A hold on the tunnel these settings describe. It does not connect yet."""
        key = (settings.via, settings.key_file, settings.jump)
        tunnel = self._tunnels.get(key)
        if tunnel is None:
            tunnel = self._tunnels[key] = self._make(settings, home, key, connect_timeout)
        lease = Lease(self, key, tunnel, slug, connect_timeout, secrets, save, listener)
        self._leases.setdefault(key, []).append(lease)
        return lease

    def _make(
        self, settings: TunnelSettings, home: Home, key: _Key, connect_timeout: float
    ) -> Tunnel:
        via = parse_via(settings.via)

        def changed() -> None:
            for lease in list(self._leases.get(key, [])):
                if lease.listener:
                    with contextlib.suppress(Exception):
                        lease.listener(lease.status)

        if via.scheme == "socks5":
            from .socks import SocksTunnel

            return SocksTunnel(via, changed)
        from .ssh import SshTunnel  # loads asyncssh, so only when a tunnel is wanted

        return SshTunnel(
            via,
            changed,
            root=home.root,
            holders=_Holders(self, key),
            key_file=settings.key_file,
            jump=settings.jump,
            connect_timeout=connect_timeout,
        )

    async def _release(self, lease: Lease) -> None:
        if lease.released:
            return
        lease.released = True
        leases = self._leases.get(lease.key, [])
        if lease in leases:
            leases.remove(lease)
        if not leases:
            self._leases.pop(lease.key, None)
            if tunnel := self._tunnels.pop(lease.key, None):
                await tunnel.close()

    async def close(self) -> None:
        tunnels, self._tunnels = list(self._tunnels.values()), {}
        self._leases = {}
        await asyncio.gather(*(tunnel.close() for tunnel in tunnels))

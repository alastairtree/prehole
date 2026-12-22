"""All the proxies: starting, stopping, and following changes made to their files."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from ..auth.base import Authenticator, NoAuth
from ..logs.writer import Cleared, TrafficLog
from ..profile import Profile
from ..secrets import Secrets
from ..store import Broken, Store
from ..tunnel import TunnelPool
from .events import Bus, Event, EventKind
from .exchange import Retention
from .server import ProxyServer, ProxyState
from .stats import Stats

_POLL = 1.0

AuthenticatorFactory = Callable[[str, Profile, Store, Callable[[str], None]], Authenticator]
_Stamp = tuple[tuple[int, int] | None, ...]


def default_authenticator(
    slug: str, profile: Profile, store: Store, on_change: Callable[[str], None]
) -> Authenticator:
    if profile.oauth is None:
        return NoAuth()
    from ..auth.oauth import OAuthAuthenticator

    return OAuthAuthenticator(slug, store, on_change)


@dataclass
class _Loaded:
    profile: Profile
    secrets: Secrets


class Supervisor:
    """Runs a proxy for every enabled profile and keeps them in step with the files."""

    def __init__(
        self,
        store: Store,
        *,
        authenticator_factory: AuthenticatorFactory = default_authenticator,
        only: Iterable[str] | None = None,
        private: bool = False,
        tunnels: TunnelPool | None = None,
    ) -> None:
        """`private` proxies take a random port and are not advertised to other preholes."""
        self.store = store
        self.bus = Bus()
        self.tunnels = tunnels or TunnelPool()  # its `asker` is how a UI answers them
        self.proxies: dict[str, ProxyServer] = {}
        self.broken: list[Broken] = []
        self._factory = authenticator_factory
        self._only = None if only is None else set(only)
        self._private = private
        self._logs: dict[str, TrafficLog] = {}
        self._stamps: dict[str, _Stamp] = {}
        self._lock = asyncio.Lock()
        self._watcher: asyncio.Task | None = None
        self.bus.subscribe(self._record)

    def _record(self, event: Event) -> None:
        log = self._logs.get(event.profile)
        if log and event.kind is EventKind.FINISHED and event.exchange is not None:
            log.record(event.exchange)

    def _announce(self, slug: str, message: str, kind: EventKind = EventKind.PROXY) -> None:
        self.bus.publish(Event(kind, slug, message=message))

    async def start(self) -> None:
        await self.refresh()
        if self._watcher is None:
            self._watcher = asyncio.create_task(self._watch())

    async def close(self) -> None:
        if self._watcher is not None:
            self._watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._watcher
            self._watcher = None
        async with self._lock:
            await asyncio.gather(*(proxy.stop() for proxy in self.proxies.values()))
            await self.tunnels.close()
            await asyncio.gather(*(log.close() for log in self._logs.values()))
            self._logs.clear()

    async def _watch(self) -> None:
        while True:
            await asyncio.sleep(_POLL)
            try:
                await self.refresh()
            except Exception as error:  # the next look may well succeed
                self._announce("", f"cannot reload the profiles: {type(error).__name__}")

    def _stamp(self, slug: str) -> _Stamp:
        stamps = []
        for path in (self.store.home.profile_file(slug), self.store.home.secrets_file(slug)):
            try:
                info = path.stat()
                stamps.append((info.st_mtime_ns, info.st_size))
            except OSError:
                stamps.append(None)
        return tuple(stamps)

    def _load(self, slug: str) -> _Loaded:
        loaded = _Loaded(self.store.load(slug), self.store.secrets(slug))
        if self._private:
            loaded.profile.listen.port = 0
        return loaded

    async def refresh(self) -> None:
        """Look at the files now and act on what changed."""
        async with self._lock:
            slugs = [s for s in self.store.slugs() if self._only is None or s in self._only]
            stamps = {slug: self._stamp(slug) for slug in slugs}
            if stamps == self._stamps:
                return
            _, broken = self.store.load_all()
            self.broken = broken
            unreadable = {entry.slug for entry in broken}
            actions = []
            for slug in [s for s in self.proxies if s not in slugs]:
                actions.append(self._remove(slug))
            for slug in slugs:
                if stamps[slug] == self._stamps.get(slug) or slug in unreadable:
                    continue  # a file that cannot be read leaves its proxy as it was
                try:
                    loaded = self._load(slug)
                except Exception as error:
                    self._announce(slug, f"cannot load: {type(error).__name__}")
                    continue
                actions.append(self._apply(slug, loaded))
            self._stamps = stamps
            await asyncio.gather(*actions)

    async def _apply(self, slug: str, loaded: _Loaded) -> None:
        proxy = self.proxies.get(slug)
        profile = loaded.profile
        if proxy is None:
            proxy = self._create(slug, loaded)
            wanted = profile.enabled if self._only is None else True
            if wanted:
                await proxy.start()
            return
        toggled = profile.enabled != proxy.profile.enabled
        running = proxy.state is ProxyState.RUNNING
        wanted = profile.enabled if toggled else proxy.state is not ProxyState.STOPPED
        same = profile == proxy.profile and loaded.secrets == proxy.secrets
        if same:
            return
        if running and wanted:
            self._logs[slug].settings = profile.logging
            if proxy.reconfigure(profile, loaded.secrets):
                await self._replace(slug, loaded, start=True)
        else:
            await self._replace(slug, loaded, start=wanted)

    def _create(self, slug: str, loaded: _Loaded) -> ProxyServer:
        def changed(message: str) -> None:
            self._announce(slug, message, EventKind.TOKEN)

        proxy = ProxyServer(
            slug,
            loaded.profile,
            loaded.secrets,
            self.store.home,
            self.bus,
            self._factory(slug, loaded.profile, self.store, changed),
            advertise=not self._private,
            tunnels=self.tunnels,
        )
        if slug not in self._logs:
            self._logs[slug] = TrafficLog(
                self.store.home,
                slug,
                loaded.profile.logging,
                lambda message: self._announce(slug, message),
            )
        self._logs[slug].settings = loaded.profile.logging
        self.proxies[slug] = proxy
        return proxy

    async def _replace(self, slug: str, loaded: _Loaded, *, start: bool) -> None:
        old = self.proxies[slug]
        if not loaded.profile.enabled and old.profile.enabled:
            old.revoke_websockets()
        # hold the tunnel open meanwhile: signing in again may need a person
        hold = old.tunnel.another() if start and old.tunnel else None
        try:
            await old.stop()
            new = self._create(slug, loaded)
            new.stats, new.history, new.retention = old.stats, old.history, old.retention
            if start:
                await new.start()
                if hold is not None and old.profile.tunnel != loaded.profile.tunnel:
                    hold.wake()  # the tunnel's own settings changed: worth another go
            else:
                self._announce(slug, "updated")
        finally:
            if hold is not None:
                await hold.release()

    async def _remove(self, slug: str) -> None:
        await self.proxies[slug].stop()
        del self.proxies[slug]
        if log := self._logs.pop(slug, None):
            await log.close()
        self._announce(slug, "removed")

    async def clear_logs(self, slug: str) -> Cleared:
        """Delete a proxy's logs and forget what it has seen; what is in flight carries on."""
        async with self._lock:  # a proxy being replaced must not take the old history along
            if slug not in self.proxies:
                raise KeyError(slug)
            proxy = self.proxies[slug]
            # queued and forgotten in one step, so no exchange falls in between
            done = self._logs[slug].clear()
            running = [e for e in proxy.history if not e.done]
            proxy.history.clear()
            proxy.history.extend(running)
            proxy.stats = Stats()
            proxy.stats.active = len(proxy.active)
            proxy.retention = Retention(count=proxy.history.maxlen or 0)
            self._announce(slug, "logs cleared")
        return await done

    async def enable(self, slug: str) -> None:
        await self._set_enabled(slug, True)

    async def disable(self, slug: str) -> None:
        await self._set_enabled(slug, False)

    async def _set_enabled(self, slug: str, enabled: bool) -> None:
        def change(profile: Profile) -> Profile | None:
            if profile.enabled == enabled:
                return None
            profile.enabled = enabled
            return profile

        self.store.update(slug, change)
        await self.refresh()
        async with self._lock:
            if proxy := self.proxies.get(slug):
                if enabled:
                    await proxy.start()
                else:
                    proxy.revoke_websockets()
                    await proxy.stop()

    async def restart(self, slug: str) -> None:
        await self.refresh()
        async with self._lock:
            if slug not in self.proxies:
                raise KeyError(slug)
            loaded = self._load(slug)
            await self._replace(slug, loaded, start=True)

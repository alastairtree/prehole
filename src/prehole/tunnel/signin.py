"""The route sign-in takes, for `tunnel.sign_in`: a provider that only the far side can reach."""

from __future__ import annotations

import contextlib
from collections.abc import AsyncGenerator

from prehole.secrets import Secrets
from prehole.store import Store

from .errors import TunnelError
from .pool import Lease, TunnelPool
from .questions import TunnelState


@contextlib.asynccontextmanager
async def sign_in_route(
    slug: str, store: Store, tunnels: TunnelPool | None = None
) -> AsyncGenerator[Lease | None]:
    """An open tunnel for token requests, or None when they go from this machine."""
    profile = store.load(slug)
    if not (profile.tunnel.via and profile.tunnel.sign_in):
        yield None
        return

    def keep(name: str, value: str) -> None:
        def change(secrets: Secrets) -> None:
            secrets.values[name] = value

        store.update_secrets(slug, change)

    pool = tunnels or TunnelPool()
    lease = pool.lease(
        profile.tunnel,
        store.home,
        slug=slug,
        connect_timeout=profile.backend.connect_timeout,
        secrets=lambda: store.secrets(slug).values,
        save=keep,
    )
    try:
        # waited for here, so that no request's time limit runs while a person types
        status = await lease.ready()
        if status.state is not TunnelState.OPEN:
            raise TunnelError(f"the ssh tunnel to {status.host} is not up: {status.detail}")
        yield lease
    finally:
        await lease.release()

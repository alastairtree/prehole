"""Try a tunnel: is it up, how far away is it, and does the backend answer from there."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

import aiohttp

from prehole import net
from prehole.profile import Backend

from .errors import TunnelError, clean
from .pool import Lease
from .questions import TunnelState, TunnelStatus

_ANSWER_TIMEOUT = 10.0


@dataclass(frozen=True)
class CheckResult:
    status: TunnelStatus
    answers: bool  # the backend sent back a response, whatever its status
    detail: str  # about the backend, or why the tunnel is not open

    @property
    def ok(self) -> bool:
        return self.status.state is TunnelState.OPEN and self.answers


async def check(lease: Lease, url: str, backend: Backend) -> CheckResult:
    """Open the tunnel, asking what has to be asked, then ask the backend for `url`."""
    status = await lease.ready()
    if status.state is not TunnelState.OPEN:
        return CheckResult(status, False, status.detail)
    try:
        async with (
            asyncio.timeout(_ANSWER_TIMEOUT),
            net.new_session(backend, lease) as session,
            session.get(url, allow_redirects=False) as response,
        ):
            return CheckResult(status, True, f"HTTP {response.status}")
    except TunnelError as error:
        detail = error.message
    except TimeoutError:
        detail = "it did not answer in time"
    except aiohttp.ClientConnectorCertificateError:
        detail = "its certificate could not be verified"
    except (aiohttp.ClientError, OSError, ValueError) as error:
        detail = clean(error) or type(error).__name__
    return CheckResult(lease.status, False, detail)

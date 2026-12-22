"""Sending a backend's requests from another machine: over ssh, or through a SOCKS proxy.

The pieces: `TunnelPool` (one connection per destination, shared), `Lease` (one user's hold, and
the route its connections take), `TunnelStatus` (where it stands) and an `Asker` for questions.
"""

from .errors import TunnelError
from .pool import Lease, TunnelPool
from .questions import Answer, Asker, Kind, Need, Question, TunnelState, TunnelStatus

__all__ = [
    "Answer",
    "Asker",
    "Kind",
    "Lease",
    "Need",
    "Question",
    "TunnelError",
    "TunnelPool",
    "TunnelState",
    "TunnelStatus",
]

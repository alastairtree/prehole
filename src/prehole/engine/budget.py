"""The memory captured bodies share: what each may keep beyond its first 64 KB."""

from __future__ import annotations

import threading
import weakref
from collections import OrderedDict
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .events import Body

HEAD = 64 * 1024  # every body may keep this much, and it is not counted
MOST = 8 * 1024 * 1024  # and no more than this, unless the log wants more
SHARED = 64 * 1024 * 1024  # what all of them together may keep beyond their heads


class Budget:
    """One allowance for every proxy's bodies, running and finished.

    A running body asks before it grows. When nothing is left, the oldest finished bodies are cut
    back to their heads; when that is not enough, the body that asked stops growing.
    """

    def __init__(self, total: int = SHARED, head: int = HEAD) -> None:
        self.total = total
        self.head = head
        self.held = 0
        self._finished: OrderedDict[int, weakref.ref[Body]] = OrderedDict()  # oldest first
        self._lock = threading.RLock()  # a body can be collected on any thread

    def grant(self, body: Body, wanted: int) -> int:
        """How many of `wanted` more bytes the body may keep."""
        free = max(0, max(self.head, body.logged) - len(body.data))  # the log's part is owed
        if wanted <= free:
            return wanted
        with self._lock:
            return free + self._take(body, wanted - free)

    def settle(self, body: Body) -> None:
        """A finished body: count all it holds beyond its head, and let it be won back."""
        with self._lock:
            owed = len(body.data) - self.head - body.charged
            if owed > 0 and self._take(body, owed) < owed:
                body.cut_to(self.head + body.charged)
            if body.charged:
                self._finished[id(body)] = weakref.ref(body)

    def refund(self, body: Body) -> None:
        """Give back what a body that was cut no longer holds."""
        with self._lock:
            spare = body.charged - max(0, len(body.data) - self.head)
            if spare > 0:
                body.charged -= spare
                self.held -= spare
            if not body.charged:  # nothing left to win back from it
                self._finished.pop(id(body), None)

    def forget(self, body: Body) -> None:
        """Give back all of a body that is gone."""
        with self._lock:
            self._finished.pop(id(body), None)
            self.held -= body.charged
            body.charged = 0

    def _take(self, body: Body, wanted: int) -> int:
        while self.held + wanted > self.total and self._finished:
            _, ref = self._finished.popitem(last=False)
            if (oldest := ref()) is not None:
                oldest.cut_to(self.head)
        got = max(0, min(wanted, self.total - self.held))
        body.charged += got
        self.held += got
        return got


BUDGET = Budget()  # the one every proxy shares

"""Counters and rates for one proxy."""

from __future__ import annotations

import time
from collections import Counter, deque
from typing import NamedTuple

from .events import Event, EventKind, Exchange, Verdict

_KEPT_SECONDS = 3600
_LATENCIES = 200


class Latency(NamedTuple):
    """Milliseconds over the recent requests, or None before the first one."""

    p50: float | None
    p95: float | None


def _percentile(ordered: list[float], fraction: float) -> float:
    return ordered[min(len(ordered) - 1, int(fraction * len(ordered)))]


class Stats:
    """Fed every exchange event of one proxy."""

    def __init__(self) -> None:
        self.total = 0  # finished exchanges
        self.active = 0
        self.denied = 0
        self.unauthorized = 0
        self.errors = 0
        self.bytes_in = 0  # from clients
        self.bytes_out = 0  # to clients
        self.by_method: Counter[str] = Counter()
        self.by_class: Counter[str] = Counter()  # "2xx", "4xx", ...
        self.last_at: float | None = None
        self._durations: deque[float] = deque(maxlen=_LATENCIES)
        self._seconds: dict[int, int] = {}

    def observe(self, event: Event) -> None:
        exchange = event.exchange
        if exchange is None:
            return
        if event.kind is EventKind.STARTED:
            self._started(exchange)
        elif event.kind is EventKind.FINISHED:
            self._finished(exchange)

    def _started(self, exchange: Exchange) -> None:
        self.active += 1
        self.last_at = exchange.started_at
        second = int(exchange.started_at)
        if second not in self._seconds:
            for old in [s for s in self._seconds if s < second - _KEPT_SECONDS]:
                del self._seconds[old]
        self._seconds[second] = self._seconds.get(second, 0) + 1

    def _finished(self, exchange: Exchange) -> None:
        self.active = max(0, self.active - 1)
        self.total += 1
        self.by_method[exchange.method] += 1
        if exchange.status is not None:
            self.by_class[f"{exchange.status // 100}xx"] += 1
        self.denied += exchange.verdict is Verdict.DENIED
        self.unauthorized += exchange.verdict is Verdict.UNAUTHORIZED
        self.errors += exchange.verdict is Verdict.ERROR
        self.bytes_in += exchange.request_body.size
        self.bytes_out += exchange.response_body.size
        # a websocket lasts as long as its client likes: it says nothing about speed
        if exchange.duration_ms is not None and exchange.method != "WS":
            self._durations.append(exchange.duration_ms)

    @property
    def latency(self) -> Latency:
        if not self._durations:
            return Latency(None, None)
        ordered = sorted(self._durations)
        return Latency(_percentile(ordered, 0.5), _percentile(ordered, 0.95))

    def per_second(self, seconds: int = 60, now: float | None = None) -> list[int]:
        """Requests started in each of the last `seconds` seconds, oldest first."""
        end = int(time.time() if now is None else now)
        return [self._seconds.get(second, 0) for second in range(end - seconds + 1, end + 1)]

from prehole.engine.events import Event, EventKind, Exchange, Verdict
from prehole.engine.stats import Stats


def run(stats, *, method="GET", status=200, ms=10.0, verdict=Verdict.FORWARDED, at=1000.0):
    exchange = Exchange(profile="x", method=method, target="/", started_at=at)
    stats.observe(Event(EventKind.STARTED, "x", exchange=exchange))
    exchange.status, exchange.duration_ms, exchange.verdict = status, ms, verdict
    exchange.request_body.size, exchange.response_body.size = 3, 5
    stats.observe(Event(EventKind.FINISHED, "x", exchange=exchange))


def test_counts():
    stats = Stats()
    assert stats.latency == (None, None)
    run(stats)
    run(stats, method="POST", status=403, verdict=Verdict.DENIED)
    run(stats, status=401, verdict=Verdict.UNAUTHORIZED, at=1002.5)
    run(stats, status=502, verdict=Verdict.ERROR, at=1002.9)
    run(stats, method="WS", status=101, ms=999999)
    stats.observe(Event(EventKind.PROXY, "x"))
    assert (stats.total, stats.active, stats.denied) == (5, 0, 1)
    assert (stats.unauthorized, stats.errors) == (1, 1)
    assert (stats.bytes_in, stats.bytes_out) == (15, 25)
    assert stats.by_method == {"GET": 3, "POST": 1, "WS": 1}
    assert stats.by_class == {"2xx": 1, "4xx": 2, "5xx": 1, "1xx": 1}
    assert stats.latency.p95 == 10.0
    assert stats.per_second(4, now=1003) == [3, 0, 2, 0]


def test_latency_is_recent_and_old_seconds_are_dropped():
    stats = Stats()
    for number in range(400):
        run(stats, ms=float(number), at=1000.0 + number)
    assert stats.latency == (300.0, 390.0)
    run(stats, at=100_000.0)
    assert sum(stats.per_second(100_000, now=100_000)) == 1
    assert stats.last_at == 100_000.0

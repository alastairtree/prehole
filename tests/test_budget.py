"""How much of the bodies is kept in memory, and whose share goes when it runs out."""

from __future__ import annotations

import asyncio
import gc
import gzip
import os

import pytest
from aiohttp import web
from large import same

from prehole.engine.budget import HEAD, MOST, SHARED, Budget
from prehole.engine.events import Body, Exchange
from prehole.engine.exchange import Capture, Retention

NONE = {"mode": "none"}
MB = 1024 * 1024


def body(budget: Budget, data: bytes = b"", *, limit: int = MOST, logged: int = 0) -> Body:
    result = Body(limit, logged=logged, budget=budget)
    result.feed(data)
    return result


def test_the_first_64_kb_are_free_and_the_rest_comes_out_of_the_budget():
    budget = Budget(total=100_000)
    one = body(budget, b"a" * (HEAD + 60_000))
    two = body(budget, b"b" * (HEAD + 60_000))
    assert (len(one.data), one.cut) == (HEAD + 60_000, False)
    assert (len(two.data), two.cut) == (HEAD + 40_000, True)
    assert budget.held == 100_000
    three = body(budget, b"c" * (HEAD + 1))
    assert (len(three.data), three.cut) == (HEAD, True)  # nothing left, but the head is its own


def test_a_body_that_was_cut_stays_the_start_of_it():
    budget = Budget(total=10)
    other = body(budget, b"x" * (HEAD + 10))
    mine = body(budget, b"a" * (HEAD + 5))
    del other  # room again
    assert budget.held == 0
    mine.feed(b"zzz")
    assert mine.data == b"a" * HEAD and mine.size == HEAD + 8 and mine.truncated


def test_the_oldest_finished_bodies_are_cut_to_make_room():
    budget = Budget(total=150_000)
    old, newer = (body(budget, b"o" * (HEAD + 70_000)) for _ in range(2))
    budget.settle(old)
    budget.settle(newer)
    running = body(budget, b"r" * (HEAD + 50_000))
    assert (len(old.data), old.cut, old.charged) == (HEAD, True, 0)
    assert len(newer.data) == HEAD + 70_000 and not newer.cut
    assert len(running.data) == HEAD + 50_000 and not running.cut
    assert budget.held == 120_000


def test_a_body_gives_its_share_back_when_it_goes():
    budget = Budget(total=10 * MB)
    one, two = body(budget, b"x" * MB), body(budget, b"y" * MB)
    budget.settle(two)
    one.cut_to(0)
    assert budget.held == MB - HEAD
    del one, two
    gc.collect()
    assert budget.held == 0


def test_never_more_than_8_mb_each_unless_the_log_wants_it():
    budget = Budget()
    assert budget.total == SHARED
    assert len(body(budget, b"x" * (MOST + 1)).data) == MOST
    logged = body(Budget(total=0), b"x" * MB, limit=MOST, logged=MB // 2)
    assert len(logged.data) == MB // 2 and logged.cut  # the log's part is owed to it
    copy = logged.for_log()
    assert copy.data is logged.data and copy.budget is None and copy.charged == 0


def test_the_log_gets_its_own_length_however_much_is_kept():
    kept = body(Budget(), b"x" * MB, logged=1000)
    assert len(kept.data) == MB
    given = kept.for_log()
    assert (len(given.data), given.size, given.truncated) == (1000, MB, True)


def test_without_a_log_no_more_than_the_head_waits_for_it():
    given = body(Budget(), b"x" * MB).for_log()
    assert len(given.data) == HEAD and given.truncated and given.size == MB


def test_nothing_is_cut_from_a_body_that_never_came():
    target = body(Budget())
    capture = Capture(target, ["a-secret-value"])
    assert not capture.decode("br")
    capture.flush()
    assert not target.cut  # the answer to a HEAD
    capture.feed(b"packed")
    assert target.cut and target.size == 6 and not target.data


def test_the_history_empties_the_oldest_and_their_share_comes_back():
    budget = Budget(total=10 * MB)
    retention = Retention(count=2)
    exchanges = []
    for _ in range(3):
        exchange = Exchange("p", "GET", "/", response_body=body(budget, b"y" * MB))
        retention.keep(exchange)
        exchanges.append(exchange)
    assert [len(e.response_body.data) for e in exchanges] == [0, MB, MB]
    assert exchanges[0].response_body.truncated
    assert budget.held == 2 * (MB - HEAD)


def test_a_compressed_body_is_decoded_no_further_than_is_kept():
    budget = Budget(total=1000)
    target = body(budget)
    capture = Capture(target, ["a-secret-value"])
    assert capture.decode("gzip")
    capture.feed(gzip.compress(b" " * (4 * MB)))
    capture.flush()
    assert len(target.data) == HEAD + 1000 and target.cut and target.decoded


async def test_200_large_downloads_at_once_stay_within_the_bound(start_proxy, client, backend):
    count, size = 200, MB
    assert count * size > 3 * SHARED  # unbounded, they would be far over it
    release = asyncio.Event()

    async def large(request):
        response = web.StreamResponse()
        response.content_length = size + 1
        await response.prepare(request)
        # no letter: what may be the start of a password is held back until more has come
        await response.write(b"." * size)
        await release.wait()  # all of them stay running
        await response.write(b"!")
        return response

    backend.routes["/large"] = large
    proxy = await start_proxy(local_auth=NONE)
    budget = proxy.server.budget = Budget()  # one that no other test draws on
    everyone = asyncio.Barrier(count + 1)

    async def download() -> None:
        async with client.get(proxy.url + "/large") as response:
            await response.content.readexactly(size)
            await everyone.wait()
            assert await response.read() == b"!"

    gc.collect()
    client.connector._limit = client.connector._limit_per_host = 0
    async with asyncio.TaskGroup() as tasks:
        for _ in range(count):
            tasks.create_task(download())
        async with asyncio.timeout(60):
            await everyone.wait()
        kept = [e.response_body for e in proxy.server.active.values()]
        held = sum(len(b.data) for b in kept)
        assert len(kept) == count
        assert held <= HEAD * count + SHARED
        assert held > SHARED  # and the budget was used
        assert budget.held == SHARED
        assert all(b.cut or len(b.data) == size for b in kept)
        release.set()


@pytest.mark.parametrize("max_mb", [1, 0.1])
async def test_the_har_holds_what_it_always_did(start_proxy, client, backend, max_mb):
    payload = os.urandom(2 * MB).hex().encode()

    async def large(request):
        return web.Response(body=payload, content_type="text/plain")

    backend.routes["/large"] = large
    proxy = await start_proxy(local_auth=NONE, logging={"bodies": True, "max_mb": max_mb})
    async with client.get(proxy.url + "/large") as response:
        assert same(await response.read(), payload)
    exchange = (await proxy.done())[0]
    assert same(exchange.response_body.data, payload)
    assert len(exchange.response_body.for_log().data) == int(max_mb * MB / 4)
    assert exchange.response_body.for_log().truncated


def test_what_was_dropped_is_not_remembered():
    budget = Budget()
    kept = [body(budget, b"x" * (HEAD + 1)) for _ in range(20)]
    for each in kept:
        budget.settle(each)
        each.cut_to(0)
    assert budget.held == 0 and not budget._finished

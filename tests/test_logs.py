import asyncio
import contextlib
import gzip
import json
import os
import stat
import subprocess
import sys
import threading
import zlib
from base64 import b64decode
from datetime import date, datetime
from pathlib import Path
from typing import Any

import pytest
from filelock import FileLock

from prehole.engine.events import Body, Exchange, Verdict
from prehole.logs import access, har, reader, writer
from prehole.logs.writer import Cleared, TrafficLog, clear_logs
from prehole.paths import Home
from prehole.profile import Logging

NOON = datetime(2026, 12, 22, 12, 0, 0).timestamp()
DAY = date(2026, 12, 22)
MB = 1024 * 1024


def body(data: bytes, limit: int = 65536) -> Body:
    result = Body(limit)
    result.feed(data)
    return result


def exchange(target="/api/x", *, response=b"ok", started=NOON, **kwargs) -> Exchange:
    values: dict[str, Any] = {
        "profile": "p",
        "method": "GET",
        "target": target,
        "client": "127.0.0.1",
        "user": "mole-shaft",
        "started_at": started,
        "status": 200,
        "duration_ms": 1.234,
        "first_byte_ms": 1.0,
        "request_headers": [("Host", "localhost:1"), ("User-Agent", "curl/8")],
        "response_headers": [("Content-Type", "text/plain")],
        "response_body": body(response),
        "backend_url": "https://api.example.com" + target,
    }
    return Exchange(**(values | kwargs))


def visible(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir() if not p.name.startswith("."))


def test_access_line_round_trips():
    line = access.format_line(exchange())
    assert line.startswith("127.0.0.1 - mole-shaft [22/Dec/2026:12:00:00 ")
    assert line.endswith('"GET /api/x HTTP/1.1" 200 2 "-" "curl/8" 1234 forwarded')
    parsed = access.parse_line(line + "\n")
    assert parsed is not None
    assert parsed.time == datetime.fromtimestamp(NOON).astimezone()
    assert (parsed.method, parsed.target, parsed.status, parsed.size) == ("GET", "/api/x", 200, 2)
    assert (parsed.referer, parsed.duration_ms, parsed.verdict) == ("", 1.234, "forwarded")


def test_access_line_cannot_be_forged():
    nasty = 'a "b" \\ \r\n\x00\x1b\x85\u2028\udcff é -'
    item = exchange(
        nasty,
        user="x y] [z",
        client="",
        status=None,
        duration_ms=None,
        verdict=Verdict.DENIED,
        request_headers=[("Referer", "-"), ("user-agent", nasty)],
    )
    line = access.format_line(item)
    assert len(line.splitlines()) == 1 and line.isprintable()
    line.encode()
    parsed = access.parse_line(line)
    assert parsed is not None
    assert (parsed.target, parsed.agent, parsed.referer) == (nasty, nasty, "-")
    assert (parsed.user, parsed.client, parsed.status) == ("x y] [z", "", None)
    assert parsed.duration_ms is None and parsed.verdict == "denied"


def test_parse_rejects_junk_and_reads_plain_combined():
    assert access.parse_line("nonsense") is None
    assert access.parse_line(access.format_line(exchange())[:40]) is None
    plain = '1.2.3.4 - - [01/Jan/2026:00:00:00 -0130] "GET / HTTP/1.0" 200 - "-" "-"'
    parsed = access.parse_line(plain)
    assert parsed is not None
    assert (parsed.size, parsed.verdict, parsed.http_version) == (0, "", "1.0")


def test_har_entry_decodes_bodies():
    item = exchange(
        "/s?q=1&e=",
        method="POST",
        request_body=body(b"\xff\x00"),
        response=gzip.compress(b'{"a": 1}'),
        response_headers=[("Content-Type", "application/json"), ("Content-Encoding", "gzip")],
    )
    value = har.entry(item)
    assert value["request"]["queryString"] == [
        {"name": "q", "value": "1"},
        {"name": "e", "value": ""},
    ]
    post = value["request"]["postData"]
    assert (b64decode(post["text"]), post["_encoding"]) == (b"\xff\x00", "base64")
    content = value["response"]["content"]
    assert (content["text"], content["size"]) == ('{"a": 1}', 8)
    assert value["timings"] | {"wait": 1.0, "receive": 0.234, "dns": -1} == value["timings"]
    assert value["_verdict"] == "forwarded" and value["_truncated"] is False


def test_har_entry_deflate_truncation_and_websocket():
    for data in (zlib.compress(b"hello"), zlib.compress(b"hello")[2:-4]):
        item = exchange(response=data, response_headers=[("Content-Encoding", "deflate")])
        assert har.entry(item)["response"]["content"]["text"] == "hello"
    # cut in the middle of a character: still text
    content = har.entry(exchange(response_body=body("é€".encode(), 4)))["response"]["content"]
    assert (content["text"], content["_truncated"]) == ("é", True)
    cut = exchange(
        response_body=body(gzip.compress(b"x" * 100), 8),
        response_headers=[("Content-Encoding", "gzip")],
    )
    assert har.entry(cut)["response"]["content"]["encoding"] == "base64"
    socket = har.entry(exchange(method="WS", messages_in=2, messages_out=3))
    assert socket["_webSocketMessages"] == 5 and socket["request"]["method"] == "GET"


def test_har_file_stays_valid_and_recovers(tmp_path):
    path = tmp_path / "x.har"
    for number in range(3):
        har.append(path, har.entry(exchange(f"/{number}")))
        log = json.loads(path.read_bytes())["log"]
        assert log["version"] == "1.2" and len(log["entries"]) == number + 1
    assert len(path.read_bytes().splitlines()) == 5
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 or os.name != "posix"
    whole = path.read_bytes()
    for cut in (len(whole) - 3, len(whole) - 40, 20, len(har.head()) + 2):
        path.write_bytes(whole[:cut])
        har.append(path, har.entry(exchange("/after")))
        targets = [e["_target"] for e in json.loads(path.read_bytes())["log"]["entries"]]
        assert targets[-1] == "/after" and targets[:-1] == ["/0", "/1", "/2"][: len(targets) - 1]
    assert [e["_target"] for e in har.read(path)] == ["/after"]


def test_surrogates_still_make_valid_json(tmp_path):
    path = tmp_path / "x.har"
    har.append(path, har.entry(exchange(request_headers=[("X", "\udcff")])))
    assert json.loads(path.read_bytes())


async def test_writer_writes_and_reader_reads(tmp_path):
    home = Home(tmp_path)
    log = TrafficLog(home, "p", Logging(bodies=True), clock=lambda: NOON)
    items = [exchange(f"/{n}", started=NOON + n) for n in range(5)]
    for item in items:
        log.record(item)
    await log.close()
    folder = home.log_dir("p")
    assert visible(folder) == ["2026-12-22.har", "2026-12-22.log"]
    if os.name == "posix":
        assert {stat.S_IMODE(p.stat().st_mode) for p in folder.glob("2026*")} == {0o600}
    assert reader.days(home, "p") == [DAY]
    last = reader.access_entries(home, "p", limit=2)
    assert [e.target for e in last] == ["/3", "/4"]
    assert [e["_target"] for e in reader.har_entries(home, "p", DAY, 2)] == ["/3", "/4"]
    found = reader.find_har_entry(home, "p", last[0])
    assert found is not None and found["_target"] == "/3"
    other = access.parse_line(access.format_line(exchange("/nope")))
    assert other is not None and reader.find_har_entry(home, "p", other) is None
    assert reader.days(home, "missing") == [] and reader.access_entries(home, "missing") == []


def test_reading_from_the_end_across_blocks(tmp_path):
    home = Home(tmp_path)
    folder = home.log_dir("p")
    folder.mkdir(parents=True)
    lines = [access.format_line(exchange(f"/{n}/" + "a" * (n * 700 % 90000))) for n in range(200)]
    (folder / "2026-12-22.log").write_text("\n".join(lines) + "\n")
    got = reader.access_entries(home, "p")
    assert [e.target.split("/")[1] for e in got] == [str(n) for n in range(200)]


async def test_record_does_not_wait_and_settings_are_live(tmp_path):
    home = Home(tmp_path)
    release = threading.Event()
    log = TrafficLog(home, "p", Logging(), clock=lambda: NOON)

    def hang() -> None:  # a disk that hangs
        release.wait(10)

    log._queue.put(hang)
    log.record(exchange("/a"))
    log.settings = Logging(access=False, bodies=True)
    log.record(exchange("/b"))
    assert reader.access_entries(home, "p") == []
    release.set()
    await log.flush()
    assert [e.target for e in reader.access_entries(home, "p")] == ["/a"]
    assert [e["_target"] for e in reader.har_entries(home, "p")] == ["/b"]
    await log.close()
    await log.close()
    log.record(exchange("/c"))
    await log.flush()


async def test_size_limit_drops_the_oldest_half(tmp_path):
    home = Home(tmp_path)
    max_mb = 8000 / MB
    log = TrafficLog(home, "p", Logging(bodies=True, max_mb=max_mb), clock=lambda: NOON)
    for n in range(100):
        log.record(exchange(f"/{n}", response=b"x" * 500))
    await log.flush()
    for path in home.log_dir("p").glob("2026*"):
        assert 2000 < path.stat().st_size <= 8000
    lines = reader.access_entries(home, "p")
    assert [e.target for e in lines] == [f"/{n}" for n in range(100 - len(lines), 100)]
    entries = json.loads((home.log_dir("p") / "2026-12-22.har").read_bytes())["log"]["entries"]
    assert [e["_target"] for e in entries] == [f"/{n}" for n in range(100 - len(entries), 100)]

    log.record(exchange("/big", response=b"y" * 20000, method="POST", request_body=body(b"q")))
    await log.close()
    entries = json.loads((home.log_dir("p") / "2026-12-22.har").read_bytes())["log"]["entries"]
    assert entries[-1]["_target"] == "/big" and entries[-1]["_truncated"] is True
    assert "text" not in entries[-1]["response"]["content"]
    assert entries[-1]["request"]["postData"]["text"] == ""
    assert (home.log_dir("p") / "2026-12-22.har").stat().st_size <= 8000


async def test_retention_at_start_and_at_a_new_day(tmp_path):
    home = Home(tmp_path)
    folder = home.log_dir("p")
    folder.mkdir(parents=True)
    locks = (".2026-12-19.log.lock", ".2026-12-20.har.lock")
    for name in (*locks, "2026-12-19.log", "2026-12-20.har", "2026-12-21.log", "other.txt"):
        (folder / name).write_text("")
    now = [NOON]
    log = TrafficLog(home, "p", Logging(keep_days=3), clock=lambda: now[0])
    await log.flush()
    assert not (folder / locks[0]).exists() and (folder / locks[1]).exists()
    assert visible(folder) == [
        "2026-12-20.har",
        "2026-12-21.log",
        "other.txt",
    ]
    now[0] += 2 * 86400
    log.record(exchange())
    await log.close()
    assert reader.days(home, "p") == [date(2026, 12, 24)]


async def test_a_failing_disk_is_reported_once(tmp_path):
    home = Home(tmp_path)
    home.logs.mkdir()
    home.log_dir("p").write_text("a file where the folder should be")
    problems: list[str] = []
    log = TrafficLog(home, "p", Logging(), problems.append, clock=lambda: NOON)
    for _ in range(3):
        log.record(exchange())
    await log.flush()
    assert len([p for p in problems if "access log" in p]) == 1
    home.log_dir("p").unlink()
    log.record(exchange())
    await log.flush()
    home.log_dir("p").joinpath("2026-12-22.log").unlink()
    home.log_dir("p").joinpath("2026-12-22.log").mkdir()
    log.record(exchange())
    await log.close()
    assert len([p for p in problems if "access log" in p]) == 2


async def test_follow_survives_trimming_and_the_day_change(tmp_path):
    home = Home(tmp_path)
    now = [NOON]
    log = TrafficLog(home, "p", Logging(max_mb=2000 / MB), clock=lambda: now[0])

    async def write(*targets: str) -> None:
        for target in targets:
            log.record(exchange(target))
        await log.flush()

    await write("/old")
    stream = reader.follow(home, "p", poll=0.01)

    async def take(count: int) -> list[str]:
        async with asyncio.timeout(5):
            return [(await anext(stream)).target for _ in range(count)]

    await write("/a", "/b")
    assert await take(2) == ["/a", "/b"]
    seen = []
    for n in range(60):  # trims the file many times
        await write(f"/n{n}")
        seen += await take(1)
    assert seen == [f"/n{n}" for n in range(60)]
    await write("/last")
    now[0] += 86400
    await write("/tomorrow")
    assert await take(2) == ["/last", "/tomorrow"]
    await log.close()


async def test_follow_starts_without_any_log(tmp_path):
    home = Home(tmp_path)
    stream = reader.follow(home, "p", poll=0.01)
    waiting = asyncio.ensure_future(anext(stream))
    log = TrafficLog(home, "p", Logging(), clock=lambda: NOON)
    log.record(exchange("/first"))
    await log.close()
    async with asyncio.timeout(5):
        assert (await waiting).target == "/first"


_CHILD = """
import asyncio, sys
from pathlib import Path
from prehole.engine.events import Exchange
from prehole.logs.writer import Cleared, TrafficLog, clear_logs
from prehole.paths import Home
from prehole.profile import Logging

async def main(root, tag, max_mb):
    log = TrafficLog(Home(Path(root)), "p", Logging(bodies=True, max_mb=max_mb), sys.exit,
                     clock=lambda: float(sys.argv[4]))
    print(flush=True)
    sys.stdin.readline()  # start together
    for n in range(150):
        item = Exchange("p", "GET", f"/{tag}/{n}", status=200, duration_ms=1.0)
        item.response_body.feed(b"x" * (n % 3 * 3000 + 10))
        log.record(item)
    await log.close()

asyncio.run(main(sys.argv[1], sys.argv[2], float(sys.argv[3])))
"""


@pytest.mark.parametrize("max_mb", [20, 0.2])
def test_two_processes_share_the_files(tmp_path, max_mb):
    command = [sys.executable, "-c", _CHILD, str(tmp_path)]
    children = [
        subprocess.Popen(
            [*command, tag, str(max_mb), str(NOON)], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
        for tag in "ab"
    ]
    for child in children:
        assert child.stdout is not None
        child.stdout.readline()
    for child in children:
        assert child.stdin is not None
        child.stdin.write(b"\n")
        child.stdin.flush()
    for child in children:
        child.communicate(timeout=60)
        assert child.returncode == 0
    folder = Home(tmp_path).log_dir("p")
    lines = (folder / "2026-12-22.log").read_bytes().splitlines()
    assert all(access.parse_line(line.decode()) for line in lines)
    entries = json.loads((folder / "2026-12-22.har").read_bytes())["log"]["entries"]
    if max_mb == 20:
        assert len(lines) == len(entries) == 300


async def test_record_never_raises(tmp_path):
    home = Home(tmp_path)
    problems: list[str] = []
    # a profile refuses such values, the writer copes with them all the same
    endless = Logging.model_construct(access=True, bodies=False, max_mb=float("inf"), keep_days=14)
    log = TrafficLog(home, "p", endless, problems.append, clock=lambda: NOON)
    log.record(exchange())
    await log.flush()
    assert len(reader.access_entries(home, "p")) == 1 and not problems
    log.settings = Logging.model_construct(access=True, max_mb="lots")
    log.record(exchange())
    await log.close()
    assert len(problems) == 1


@pytest.mark.skipif(os.name != "posix", reason="needs a file size limit")
@pytest.mark.parametrize("existing", [0, 3])
def test_a_failed_append_leaves_the_har_valid(tmp_path, existing):
    import resource
    import signal

    path = tmp_path / "x.har"
    for _ in range(existing):
        har.append(path, har.entry(exchange()))
    before = path.read_bytes() if existing else b""
    old = resource.getrlimit(resource.RLIMIT_FSIZE)
    handler = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (len(before) + 40, old[1]))
        with pytest.raises(OSError):
            har.append(path, har.entry(exchange()))
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, old)
        signal.signal(signal.SIGXFSZ, handler)
    assert (path.read_bytes() if path.exists() else b"") == before
    har.append(path, har.entry(exchange()))
    assert len(json.loads(path.read_bytes())["log"]["entries"]) == existing + 1


async def test_bodies_replaced_after_record_are_still_written(tmp_path):
    home = Home(tmp_path)
    log = TrafficLog(home, "p", Logging(bodies=True), clock=lambda: NOON)

    release = threading.Event()

    def hang() -> None:
        release.wait(10)

    log._queue.put(hang)
    item = exchange(response=b"kept", request_body=body(b"sent"))
    log.record(item)
    item.response_body.data = bytearray()
    item.request_body = Body(0)
    item.response_headers.clear()
    release.set()
    await log.close()
    [entry] = reader.har_entries(home, "p")
    assert entry["response"]["content"]["text"] == "kept"
    assert entry["request"]["postData"]["text"] == "sent"
    assert entry["response"]["headers"]


def _filled(home: Home) -> Path:
    folder = home.log_dir("p")
    folder.mkdir(parents=True)
    (folder / "2026-12-09.log").write_bytes(b"x" * 10)
    (folder / "2026-12-22.har").write_bytes(b"y" * 5)
    (folder / "notes.txt").write_text("mine")
    return folder


def test_clearing_takes_only_the_logs_prehole_names(tmp_path):
    home = Home(tmp_path / "home")
    folder = _filled(home)
    outside = tmp_path / "keep.log"
    outside.write_text("not prehole's")
    linked = 0
    with contextlib.suppress(OSError):  # Windows may not allow making a link
        (folder / "2026-12-01.log").symlink_to(outside)
        linked = 1
    found = reader.summary(home, "p")
    assert (found.files, found.oldest) == (2 + linked, date(2026, 12, 1 if linked else 9))
    assert clear_logs(home, "p") == Cleared(2 + linked, [])
    assert visible(folder) == ["notes.txt"] and outside.read_text() == "not prehole's"
    assert clear_logs(home, "missing") == Cleared(0, [])
    assert reader.summary(home, "p") == (0, 0, None)


async def test_clearing_keeps_its_place_among_the_writes(tmp_path):
    home = Home(tmp_path)
    log = TrafficLog(home, "p", Logging(bodies=True), clock=lambda: NOON)
    log.record(exchange("/before"))
    done = log.clear()
    log.record(exchange("/after"))
    assert (await done).removed == 2
    await log.close()
    assert [e.target for e in reader.access_entries(home, "p")] == ["/after"]
    assert [e["_target"] for e in reader.har_entries(home, "p")] == ["/after"]


def test_clearing_takes_what_a_killed_prehole_left(tmp_path):
    home = Home(tmp_path)
    folder = home.log_dir("p")
    folder.mkdir(parents=True)
    old, new = folder / ".abc.tmp", folder / ".def.tmp"
    old.write_text("a body")
    new.write_text("being written now")
    os.utime(old, (1, 1))
    clear_logs(home, "p")
    assert not old.exists() and new.exists()


def test_clearing_waits_for_whoever_is_writing(tmp_path, monkeypatch):
    home = Home(tmp_path)
    folder = _filled(home)
    monkeypatch.setattr(writer, "_LOCK_TIMEOUT", 0.01)
    with FileLock(folder / ".2026-12-09.log.lock"):
        assert clear_logs(home, "p") == Cleared(1, ["2026-12-09.log"])
    assert clear_logs(home, "p") == Cleared(1, [])

"""JSON laid out for reading."""

from __future__ import annotations

import json
import random
import time

import pytest

from prehole.engine.events import Body
from prehole.tui.indent import indented
from prehole.tui.request import Side, body_view

LOTS = 10**9


def laid(text: str) -> str:
    found = indented(text, LOTS)
    assert found is not None
    assert found[1] == len(text)
    return found[0]


@pytest.mark.parametrize(
    "value",
    [
        {"a": 1, "b": [1, 2, {"c": None}], "d": {}, "e": [], "f": 'x, {y}: ["z"]\\'},
        [],
        "alone",
        [[[]], [{}], {"k": [True, False, None, -1.5e-7]}],
        {"é": "漢😀", "tab": "a\tb\nc"},
    ],
)
def test_it_looks_as_json_dumps_would_have_it(value):
    wanted = json.dumps(value, indent=2, ensure_ascii=False)
    assert laid(json.dumps(value)) == wanted
    assert laid(json.dumps(value, indent=7)) == wanted
    assert laid(json.dumps(value, separators=(",", ":"), ensure_ascii=False)) == wanted


def test_what_a_parser_would_lose_stays():
    text = '{"n": 1.0, "big": 12345678901234567890123, "e": 1E400, "n": 2}'
    assert laid(text) == (
        '{\n  "n": 1.0,\n  "big": 12345678901234567890123,\n  "e": 1E400,\n  "n": 2\n}'
    )


def test_a_line_of_json_each():
    assert laid('{"a":1}\n{"a":2}\n').replace("\n", "") == '{  "a": 1}{  "a": 2}'


def test_json_that_is_cut_short_anywhere():
    text = json.dumps({"id": 1, "name": 'wé "q"', "of": [1.5, True, {"x": None}]})
    whole = "".join(laid(text).split())
    for cut in range(1, len(text)):
        found = indented(text[:cut], LOTS)
        assert found is not None, text[:cut]
        if text[cut - 1] in "]},:":  # nothing cut in two
            assert whole.startswith("".join(found[0].split()))


@pytest.mark.parametrize(
    "text",
    [
        "[info] started",
        "{% if x %}",
        "[1 2]",
        "{]",
        "[1]]",
        "{a: 1}",
        '{"a" 1}',
        "[,]",
        '["open\n", 1]',
        "{'a': 1}",
        "[link](there)",
    ],
)
def test_what_is_not_json_is_left_alone(text):
    assert indented(text, LOTS) is None
    assert body_view(Side([], text.encode(), len(text.encode()))).plain == text


def test_only_as_much_as_is_shown_is_laid_out():
    rows = [{"id": n, "name": "thing"} for n in range(400_000)]
    text = json.dumps(rows)
    began = time.perf_counter()
    out, read = indented(text, 100_000) or ("", 0)
    assert time.perf_counter() - began < 2
    assert 100_000 <= len(out) < 101_000 and read < 100_000
    assert "".join(out.split()) == "".join(text[:read].split())


def test_random_json_keeps_every_character_but_space():
    pick = random.Random(7)

    def value(depth: int):
        if depth and pick.random() < 0.6:
            if pick.random() < 0.5:
                return [value(depth - 1) for _ in range(pick.randrange(4))]
            return {f'k{n}"\\': value(depth - 1) for n in range(pick.randrange(4))}
        return pick.choice([0, -1.25, 10**30, "", "a \\ b", 'say "hi"', "漢", None, True])

    for _ in range(300):
        thing = value(6)
        assert laid(json.dumps(thing)) == json.dumps(thing, indent=2, ensure_ascii=False)


def test_a_body_that_was_cut_is_indented_and_says_how_much_there_is():
    text = json.dumps([{"id": n, "title": "Weekly report"} for n in range(5000)]).encode()
    kept = Body(70_000)
    kept.feed(text)
    side = Side([("Content-Type", "application/json")], bytes(kept.data), kept.size, True)
    shown = body_view(side).plain
    assert shown.startswith('[\n  {\n    "id": 0,\n    "title": "Weekly report"\n  },\n')
    assert "cut off" in shown and "c copies that" in shown


def test_a_long_string_alone_is_cut_and_says_so():
    text = json.dumps({"data": "x" * 300_000}).encode()
    shown = body_view(Side([], text, len(text))).plain
    assert "showing 100 kB of 300 kB" in shown and "c copies all" in shown

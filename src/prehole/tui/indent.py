"""JSON laid out for reading, straight from its text: also when it is very long, or cut short."""

from __future__ import annotations

import json
import re

_TOKEN = re.compile(
    r"""
    (?P<space>\s+)
    | (?P<string>"[^"\\\n]*(?:\\.[^"\\\n]*)*(?P<end>"|\\?))
    | (?P<open>[{\[]) | (?P<close>[}\]]) | (?P<comma>,) | (?P<colon>:)
    | (?P<plain>[^\s{}\[\],:"]+)
    """,
    re.VERBOSE | re.DOTALL,
)
_PLAIN = re.compile(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null|NaN|-?Infinity")
_DEEPEST = 60  # further in than this only costs width


def _readable(string: str) -> str:
    r"""A string with its \u escapes as the characters they stand for."""
    if "\\u" not in string:
        return string
    try:
        return json.dumps(json.loads(string), ensure_ascii=False)
    except ValueError:
        return string


def indented(text: str, limit: int) -> tuple[str, int] | None:
    """The text indented, until there are `limit` characters, and how many of its own that took.

    None if it is not JSON. Nothing but space between the values changes: numbers keep their
    digits, and a key that is there twice stays there twice.
    """
    out: list[str] = []
    size = at = 0
    stack: list[str] = []
    after = ""  # what came last: "open", "comma", "colon", "value" or, at the start, nothing

    def fresh() -> str:
        return "\n" + "  " * min(len(stack), _DEEPEST)

    while at < len(text) and size < limit:
        found = _TOKEN.match(text, at)
        kind = found.lastgroup if found else None
        if found is None or kind is None:
            return None
        token, last = found[0], found.end() == len(text)
        at = found.end()
        if kind == "space":
            continue
        if kind in ("close", "comma", "colon"):
            if (
                after in ("", "comma", "colon")
                or not stack
                or (kind != "close" and after == "open")
            ):
                return None
            if kind == "close":
                if stack.pop() + token not in ("{}", "[]"):
                    return None
                piece = token if after == "open" else fresh() + token
                after = "value"
            else:
                piece = token if kind == "comma" else ": "
                after = kind
        else:
            if after == "value":
                if stack:
                    return None
                piece = "\n"  # one value after another, a line each
            else:
                piece = fresh() if after in ("open", "comma") else ""
            if kind == "string":
                if found["end"] != '"' and not last:
                    return None
                token = _readable(token)
            elif kind == "plain" and not last and not _PLAIN.fullmatch(token):
                return None
            piece += token
            after = "value"
            if kind == "open":
                stack.append(token)
                after = "open"
        out.append(piece)
        size += len(piece)
    return "".join(out), at

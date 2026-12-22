"""Whether a GraphQL request only reads, for read-only mode.

Security code. A wrong yes lets a write through, so whatever two servers could read in two ways
is a no, even when the specification allows it.
"""

from __future__ import annotations

import json
import re

from multidict import CIMultiDictProxy

from .policy import FRAMING_HEADERS

_ENVELOPE = frozenset({"query", "variables", "operationName", "extensions"})
# Control characters, and what some lexers take for a new line and others do not: a comment or a
# string could end in a different place for the backend than here. A lone \r is one of these.
_AMBIGUOUS = re.compile(r"[^\t\n\r\x20-\x7e\xa0-\u2027\u202a-\ud7ff\ue000-\ufefe\uff00-\U0010ffff]")
_LONE_RETURN = re.compile(r"\r(?!\n)")
# Servers disagree about where a block string ends. What follows could be a mutation to them and
# text to us, so none is allowed.
_BLOCK = '"""'
# Every repetition is possessive: the alternatives never overlap, so there is nothing to go back to.
_TOKEN = re.compile(
    r"""
    (?P<skip> [ \t,\r\n]++ | \#[^\r\n]*+ )
  | (?P<string> "(?!"") (?: [^"\\\r\n] | \\["\\/bfnrt] | \\u[0-9a-fA-F]{4} )*+ " )
  | (?P<name> [_A-Za-z][_0-9A-Za-z]*+ )
    # "1mutation" is an error to some and two words to others
  | (?P<number> -?(?:0|[1-9][0-9]*+)(?:\.[0-9]++)?(?:[eE][+-]?[0-9]++)?(?![0-9_A-Za-z.]) )
  | (?P<mark> \.\.\. | [!$&()\[\]{}:=@|] )
    """,
    re.VERBOSE,
)
# A JSON string, closed or not, or a bracket outside one
_JSON_MARK = re.compile(rb'"(?:[^"\\]|\\.)*+"?|[\[{\]}]', re.DOTALL)
_LARGEST = 256 * 1024  # reading it holds up every other request
_DEEPEST = 100  # far more than a person's variables, far less than any parser's own limit
_CLOSERS = {"{": "}", "(": ")", "[": "]"}
_Tokens = list[str]  # names and marks as written; a string is '"' and a number "0"


def json_only(headers: CIMultiDictProxy[str]) -> bool:
    """The headers leave the backend one way to read the body: as plain UTF-8 JSON."""
    types = headers.getall("Content-Type", [])
    if len(types) != 1 or "Content-Encoding" in headers:
        return False
    # Content_Type is Content-Type too for some servers, and the last one wins
    if any("_" in name and name.lower().replace("_", "-") in FRAMING_HEADERS for name in headers):
        return False
    # a header named by Connection is not forwarded, and without its type a body is anything
    named = ",".join(headers.getall("Connection", [])).split(",")
    if any(n.strip().lower() not in ("", "keep-alive", "close") for n in named):
        return False
    kind, *params = types[0].split(";")
    return kind.strip().lower() == "application/json" and all(
        p.strip().lower() in ("", "charset=utf-8", 'charset="utf-8"') for p in params
    )


def only_reads(body: bytes) -> bool:
    """Whether a request body is one or more GraphQL queries and nothing else."""
    if len(body) > _LARGEST or _too_deep(body):
        return False
    try:
        data = json.loads(
            body.decode("utf-8"), object_pairs_hook=_once_each, parse_constant=_not_json
        )
    except (ValueError, RecursionError):
        return False
    batch = data if isinstance(data, list) else [data]
    return bool(batch) and all(map(_is_query, batch))


def _too_deep(body: bytes) -> bool:
    """Whether the JSON nests so far that parsers, Python's own versions too, disagree on it."""
    depth = 0
    for match in _JSON_MARK.finditer(body):
        mark = match[0]
        depth += (mark in b"[{") - (mark in b"]}")
        if depth > _DEEPEST:
            return True
    return False


def _once_each(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a key appears twice")  # parsers differ on which one counts
    return found


def _not_json(word: str) -> None:
    raise ValueError(f"{word} is not JSON")


def _is_query(item: object) -> bool:
    # Only these keys, spelled exactly so: some servers match keys whatever their case, and some
    # run a stored document named by another key instead of the one that was read here.
    if not isinstance(item, dict) or not item.keys() <= _ENVELOPE:
        return False
    if item.get("extensions") not in (None, {}):  # persisted queries
        return False
    if not isinstance(item.get("variables"), dict | None):
        return False
    if not isinstance(item.get("operationName"), str | None):
        return False
    document = item.get("query")
    if not isinstance(document, str):
        return False
    tokens = _tokens(document)
    return tokens is not None and _only_queries(tokens, item.get("operationName"))


def _tokens(document: str) -> _Tokens | None:
    if _BLOCK in document or _AMBIGUOUS.search(document) or _LONE_RETURN.search(document):
        return None
    out: _Tokens = []
    at = 0
    while at < len(document):
        match = _TOKEN.match(document, at)
        if match is None:
            return None
        at = match.end()
        kind = match.lastgroup
        if kind in ("name", "mark"):
            out.append(match[0])
        elif kind in ("string", "block"):
            out.append('"')
        elif kind == "number":
            out.append("0")
    return out


def _only_queries(tokens: _Tokens, wanted: str | None) -> bool:
    """Every top-level definition is `{`, `query` or `fragment`, and at least one asks something.

    The operation `wanted` has to be one of the queries, or the backend sees one we do not.
    """
    at, asked = 0, False
    named: set[str] = set()

    def peek() -> str:
        return tokens[at] if at < len(tokens) else ""

    def name() -> bool:
        nonlocal at
        word = peek()
        if not word or not (word[0] == "_" or word[0].isalpha()):
            return False
        at += 1
        return True

    def group() -> bool:
        """Step over a bracketed group, with all that is inside it properly closed."""
        nonlocal at
        expected: list[str] = []
        while at < len(tokens):
            word = tokens[at]
            at += 1
            if word in _CLOSERS:
                expected.append(_CLOSERS[word])
            elif word in _CLOSERS.values():
                if not expected or expected.pop() != word:
                    return False
                if not expected:
                    return True
        return False

    def directives() -> bool:
        nonlocal at
        while peek() == "@":
            at += 1
            if not name() or (peek() == "(" and not group()):
                return False
        return True

    while at < len(tokens):
        word = peek()
        if word == "query":
            at += 1
            called = peek()
            if name():
                named.add(called)
            if (peek() == "(" and not group()) or not directives():
                return False
        elif word == "fragment":
            at += 1
            if peek() == "on" or not name() or peek() != "on":
                return False
            at += 1
            if not name() or not directives():
                return False
        elif word != "{":
            return False  # mutation, subscription, a type definition or junk
        if peek() != "{" or not group():
            return False
        asked = asked or word != "fragment"
    return asked and (not wanted or wanted in named)

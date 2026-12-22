"""Path checks and the allow/deny/read-only rules; see docs/developing/design.md."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes

from prehole.profile import READ_METHODS, Policy

# A typo in a deny rule must not silently deny nothing, so method names are a fixed list.
_METHOD_NAMES = (
    "GET HEAD POST PUT PATCH DELETE OPTIONS TRACE CONNECT WS QUERY PURGE LINK UNLINK SEARCH "
    "REPORT PROPFIND PROPPATCH MKCOL COPY MOVE LOCK UNLOCK"
)
METHODS = frozenset(_METHOD_NAMES.split())
# not a method: in read_only_allow, a POST whose body holds only GraphQL queries
GRAPHQL = "GRAPHQL"
OVERRIDE_HEADERS = frozenset({"x-http-method-override", "x-method-override", "x-http-method"})
# some frameworks route by these instead of the path that was checked
PATH_HEADERS = frozenset({"x-original-url", "x-rewrite-url"})
# what says how to read a body
FRAMING_HEADERS = frozenset(
    {"content-type", "content-encoding", "content-length", "transfer-encoding", "connection"}
)
MAX_PATTERN = 1000

_PARAMS_RE = re.compile(r";[^/]*")
_SLASHES_RE = re.compile(r"//+")
_TOKEN_RE = re.compile(r"/\*\*+(?=/|$)|\*\*+|\*|\?|.", re.DOTALL)
_ID_RE = re.compile(
    r"\d+"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|(?=[a-fA-F]*\d)[0-9a-fA-F]{16,}"
)


class BadPath(ValueError):
    """A request path prehole refuses to forward; the message is safe to show a client."""


def _collapse(path: str) -> str:
    return _SLASHES_RE.sub("/", path)


def _normalise(path: str) -> str:
    return _collapse(unicodedata.normalize("NFKC", path))


def _decode(raw_path: str) -> tuple[str, str]:
    """Check a raw path and return it decoded once, and twice (as a careless backend might)."""
    if not raw_path.startswith("/"):
        raise BadPath("the path must start with /")
    if "\\" in raw_path:
        raise BadPath("the path contains a backslash")
    if "?" in raw_path or "#" in raw_path:
        raise BadPath("the path contains a query or fragment character")
    lowered = raw_path.lower()
    if "%2f" in lowered or "%5c" in lowered:
        raise BadPath("the path contains an encoded slash or backslash")
    try:
        once = unquote_to_bytes(raw_path.encode("utf-8", "surrogateescape")).decode("utf-8")
    except UnicodeError:
        raise BadPath("the path is not valid UTF-8") from None
    if any(unicodedata.category(char) == "Cc" for char in once):
        raise BadPath("the path contains a control character")
    lowered = once.lower()
    if "%2f" in lowered or "%5c" in lowered:
        raise BadPath("the path contains a doubly encoded slash or backslash")
    twice = unquote_to_bytes(once).decode("utf-8", "replace")
    for form in (once, twice):
        for candidate in (form, unicodedata.normalize("NFKC", form)):
            for segment in re.split(r"[/\\]", candidate):
                if segment.split(";", 1)[0] in (".", ".."):
                    raise BadPath("the path contains a . or .. segment")
    return once, twice


def _matching_form(path: str) -> str:
    return _collapse(_PARAMS_RE.sub("", path))


def clean_path(raw_path: str) -> str:
    """Turn the raw path (no query) into the path rules are matched against, or raise BadPath."""
    return _matching_form(_decode(raw_path)[0])


class _Glob:
    """A glob run as a bit-parallel NFA: linear in the path, so nothing can backtrack."""

    def __init__(self, pattern: str):
        literals: dict[str, int] = {}
        one = seg_loop = any_loop = skip1 = skip2 = 0
        size = 0
        previous = ""
        for part in _TOKEN_RE.findall(pattern):
            bit = 1 << size
            if part.startswith("/**"):
                if previous.startswith("/**"):
                    continue
                # optional "/" followed by anything, so /x/** also matches /x
                literals["/"] = literals.get("/", 0) | bit
                skip2 |= bit
                any_loop |= bit << 1
                skip1 |= bit << 1
                size += 2
            else:
                if part.startswith("**"):
                    any_loop |= bit
                    skip1 |= bit
                elif part == "*":
                    seg_loop |= bit
                    skip1 |= bit
                elif part == "?":
                    one |= bit
                else:
                    literals[part] = literals.get(part, 0) | bit
                size += 1
            previous = part
        self._literals = literals
        self._one, self._seg_loop, self._any_loop = one, seg_loop, any_loop
        self._skip1, self._skip2 = skip1, skip2
        self._accept = 1 << size

    def _closure(self, state: int) -> int:
        while True:
            grown = state | (state & self._skip1) << 1 | (state & self._skip2) << 2
            if grown == state:
                return state
            state = grown

    def fullmatch(self, path: str) -> bool:
        state = self._closure(1)
        for char in path:
            advance = self._literals.get(char, 0)
            stay = self._any_loop
            if char != "/":
                advance |= self._one
                stay |= self._seg_loop
            state = self._closure((state & advance) << 1 | state & stay)
            if not state:
                return False
        return bool(state & self._accept)


class Rule:
    """One parsed "[METHOD[,METHOD]] pattern" rule."""

    def __init__(self, text: str, methods: frozenset[str], pattern: str):
        self.text = text
        self.methods = methods
        self._regex: re.Pattern[str] | None = None
        self._regex_ci: re.Pattern[str] | None = None
        self._glob: _Glob | None = None
        self._glob_ci: _Glob | None = None
        if pattern.startswith("re:"):
            try:
                self._regex = re.compile(pattern[3:])
                self._regex_ci = re.compile(pattern[3:], re.IGNORECASE)
            except re.error as error:
                raise ValueError(f"rule {text!r}: bad regular expression: {error}") from None
        else:
            pattern = _collapse(pattern).rstrip("/")
            self._glob = _Glob(pattern)
            self._glob_ci = _Glob(_normalise(pattern).casefold())

    @classmethod
    def parse(cls, text: str, *, graphql: bool = False) -> Rule:
        """Parse a rule, raising ValueError when it could not work as written.

        `graphql` says the rule is for read_only_allow, the one list that takes GRAPHQL.
        """
        stripped = text.strip()
        if len(stripped) > MAX_PATTERN:
            raise ValueError(f"rule is longer than {MAX_PATTERN} characters")
        methods: frozenset[str] = frozenset()
        pattern = stripped
        if not stripped.startswith(("/", "*", "re:")):
            match = re.match(r"([A-Za-z]+(?:\s*,\s*[A-Za-z]+)*)\s+(.+)", stripped, re.DOTALL)
            if not match:
                raise ValueError(
                    f'rule {text!r}: expected "[METHOD[,METHOD]] /path", e.g. "DELETE /api/**"'
                )
            methods = frozenset(name.strip().upper() for name in match[1].split(","))
            if GRAPHQL in methods:
                if not graphql:
                    raise ValueError(f"rule {text!r}: GRAPHQL works only in read_only_allow")
                if len(methods) > 1:
                    raise ValueError(f"rule {text!r}: GRAPHQL cannot share a rule with methods")
            elif unknown := methods - METHODS:
                raise ValueError(f"rule {text!r}: unknown method {', '.join(sorted(unknown))}")
            pattern = match[2].strip()
        if not pattern.startswith(("/", "*", "re:")):
            raise ValueError(f'rule {text!r}: the path must start with "/", "*" or "re:"')
        return cls(stripped, methods, pattern)

    def matches(self, method: str, path: str, *, ignore_case: bool = False) -> bool:
        """Whether a cleaned path matches; ignore_case also ignores unicode compatibility forms."""
        method = method.upper()
        # a rule for GET covers HEAD, which asks the same question for a shorter answer
        if (
            self.methods
            and method not in self.methods
            and not (method == "HEAD" and "GET" in self.methods)
        ):
            return False
        paths = [path]
        if ignore_case:
            paths.append(_normalise(path))
        for candidate in paths:
            bare = candidate.rstrip("/")
            regex = self._regex_ci if ignore_case else self._regex
            glob = self._glob_ci if ignore_case else self._glob
            if regex is not None:
                if any(regex.fullmatch(form) for form in (candidate, bare or "/", bare + "/")):
                    return True
            elif glob is not None and glob.fullmatch(bare.casefold() if ignore_case else bare):
                return True
        return False

    def __repr__(self) -> str:
        return f"Rule({self.text!r})"


@dataclass(frozen=True)
class Decision:
    """Whether a request may go through, and why not."""

    allowed: bool
    reason: str = ""
    rule: str = ""
    # refused, unless the body turns out to hold only GraphQL queries (engine/graphql.py)
    graphql: bool = False


class PolicyEngine:
    """A profile's policy, compiled."""

    def __init__(self, policy: Policy):
        self._read_only = policy.read_only
        self._read_only_allow = [Rule.parse(text, graphql=True) for text in policy.read_only_allow]
        self._allow = [Rule.parse(text) for text in policy.allow]
        self._deny = [Rule.parse(text) for text in policy.deny]

    def decide(self, method: str, raw_path: str, headers: Mapping[str, str]) -> Decision:
        """Judge a request; BadPath propagates."""
        once, twice = _decode(raw_path)
        path = _matching_form(once)
        method = method.upper()
        if method in ("CONNECT", "TRACE", GRAPHQL):  # GRAPHQL is a kind of rule, not a method
            return Decision(False, f"{method} is not allowed through prehole")
        if self._read_only or self._allow or self._deny or self._read_only_allow:
            for name, value in headers.items():
                # CGI and WSGI servers cannot tell "_" from "-"
                normal = name.lower().replace("_", "-")
                if normal in OVERRIDE_HEADERS and value.strip().upper() != method:
                    return Decision(False, f"the {name} header could change the method")
                if normal in PATH_HEADERS:
                    return Decision(False, f"the {name} header could change the path")

        # deny sees every way a backend might read the path
        forms = dict.fromkeys((path, _collapse(once), _matching_form(twice), _collapse(twice)))
        # a websocket opens with a GET, so denying the GET denies it too
        methods = ("WS", "GET") if method == "WS" else (method,)
        for rule in self._deny:
            if any(rule.matches(m, form, ignore_case=True) for m in methods for form in forms):
                return Decision(False, "denied by a rule", rule.text)

        if_query = False
        if self._read_only and method not in READ_METHODS:
            listed = next((r for r in self._read_only_allow if r.matches(method, path)), None)
            if listed is None:
                # only for a path written plainly: nothing a backend could read another way
                if_query = (
                    method == "POST"
                    and raw_path == path
                    and any(
                        GRAPHQL in r.methods and r.matches(GRAPHQL, path)
                        for r in self._read_only_allow
                    )
                )
                if not if_query:
                    return Decision(False, f"read-only mode does not allow {method}", "read_only")

        allowed = Decision(True)
        if self._allow:
            rule = next((r for r in self._allow if r.matches(method, path)), None)
            if rule is None:
                return Decision(False, "no allow rule matches")
            allowed = Decision(True, rule=rule.text)
        if if_query:
            why = "read-only mode allows only GraphQL queries here"
            return Decision(False, why, "read_only", graphql=True)
        return allowed


def rule_for(method: str, raw_path: str) -> str:
    """Suggest a rule for requests like this one, with ids replaced by *."""
    segments = [
        "*" if _ID_RE.fullmatch(segment) else segment
        for segment in clean_path(raw_path).rstrip("/").split("/")
    ]
    path = "/".join(segments) or "/"
    # a trailing space would be lost when the rule is parsed
    path = path.replace(" ", "?")
    return f"{method.upper()} {path}"

"""One exchange, side by side, and below it the bytes."""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import json
import ssl
import time
from collections.abc import AsyncGenerator, Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, ClassVar, TypeVar

import aiohttp
from pydantic import ValidationError
from pygments.token import Comment, Keyword, Name, Number, Operator, Punctuation, String, Token
from rich.cells import cell_len, get_character_cell_size
from rich.segment import Segment
from rich.style import Style
from rich.syntax import ANSISyntaxTheme, Syntax
from rich.text import Text
from textual import events, work
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Container, VerticalScroll
from textual.geometry import Size
from textual.scroll_view import ScrollView
from textual.selection import Selection
from textual.strip import Strip
from textual.widget import Widget
from textual.widgets import Static
from yarl import URL

from prehole import style
from prehole.engine.events import Event, Exchange, HeaderList, Verdict
from prehole.engine.headers import HOP_BY_HOP, MASK
from prehole.engine.policy import BadPath, PolicyEngine, rule_for
from prehole.engine.rewrite import Decoder
from prehole.engine.server import ProxyServer, ProxyState
from prehole.logs.access import AccessEntry
from prehole.profile import HEADER_NAME_RE, READ_METHODS, Policy, Profile
from prehole.save import default_folder, free_path, suggested_name
from prehole.shell import Shell, curl, current, quote, variable
from prehole.store import StoreError
from prehole.tui.base import DepthScreen, Keys
from prehole.tui.dialogs import Confirm
from prehole.tui.indent import indented
from prehole.tui.takeout import Again, SaveAs
from prehole.tui.traffic import clean, rule_of

_DECODED_LIMIT = 4 * 1024 * 1024  # decompressed for reading
_WHOLE_LIMIT = 64 * 1024 * 1024  # decompressed for copying and saving
_SHOWN_CHARS = 100_000
_COMMAND_BYTES = 64 * 1024  # the most of a body put into a curl command
_COLOURED_LINE = 4000
_QUICK = 1024 * 1024  # a body of no more than this is copied without a detour
T = TypeVar("T")
_PACKED = {"br": ".br", "zstd": ".zst", "compress": ".Z"}
_INLINE_BYTES = 4000  # a body this small is laid out at once, the rest away from the event loop

THEME = ANSISyntaxTheme(
    {
        Token: Style(color=style.TEXT),
        Comment: Style(color=style.MUTED, italic=True),
        Keyword: Style(color=style.AMBER),
        Name.Tag: Style(color=style.VIOLET),
        Name.Attribute: Style(color=style.GOLD),
        String: Style(color=style.TEAL),
        Number: Style(color=style.AMBER),
        Operator: Style(color=style.MUTED),
        Punctuation: Style(color=style.MUTED),
    }
)


@dataclass
class Side:
    headers: HeaderList = field(default_factory=list)
    body: bytes = b""  # as captured
    size: int = 0  # as it really was
    truncated: bool = False
    broken: bool = False  # the connection ended before it did
    decoded: bool = False  # kept decompressed, so `body` and `size` do not compare
    running: bool = False  # more may come

    def header(self, name: str) -> str:
        return next((v for k, v in self.headers if k.lower() == name), "")

    @property
    def masked(self) -> bool:
        return MASK.encode() in self.body or b"[masked by prehole]" in self.body


@dataclass
class Shot:
    """An exchange as this screen needs it, wherever it came from."""

    name: str
    method: str
    target: str
    status: int | None = None
    reason: str = ""
    verdict: str = "forwarded"
    note: str = ""
    rule: str = ""
    started: datetime | None = None
    duration: float | None = None
    first_byte: float | None = None
    backend_url: str = ""
    request: Side = field(default_factory=Side)
    response: Side = field(default_factory=Side)
    running: bool = False
    messages: tuple[int, int] | None = None
    captured: bool = True  # False: only the access log line survives


def _from_exchange(e: Exchange) -> Shot:
    def side(headers: HeaderList, body: Any) -> Side:
        broken, running = e.done and body.broken, not e.done
        # blanking credentials changes lengths, so comparing them does not say if it was cut
        return Side(headers, bytes(body.data), body.size, body.cut, broken, body.decoded, running)

    return Shot(
        name=f"#{e.id}",
        method=e.method,
        target=e.target,
        status=e.status,
        reason=e.reason,
        verdict=str(e.verdict),
        note=e.note,
        rule=rule_of(e) if e.verdict is Verdict.DENIED else "",
        started=datetime.fromtimestamp(e.started_at),
        duration=e.duration_ms,
        first_byte=e.first_byte_ms,
        backend_url=e.backend_url,
        request=side(e.request_headers, e.request_body),
        response=side(e.response_headers, e.response_body),
        running=not e.done,
        messages=(e.messages_in, e.messages_out) if e.method == "WS" else None,
    )


def _har_body(part: dict[str, Any], encoding: str) -> bytes:
    text = str(part.get("text", ""))
    if part.get(encoding) == "base64":
        try:
            return base64.b64decode(text)
        except (binascii.Error, ValueError):
            return b""
    return text.encode("utf-8", "replace")


def _from_har(entry: dict[str, Any]) -> Shot:
    request, response = entry.get("request") or {}, entry.get("response") or {}

    def headers(part: dict[str, Any]) -> HeaderList:
        return [(str(h.get("name")), str(h.get("value"))) for h in part.get("headers") or []]

    post, content = request.get("postData") or {}, response.get("content") or {}
    try:
        started = datetime.fromisoformat(entry["startedDateTime"])
    except (KeyError, TypeError, ValueError):
        started = None
    websocket = entry.get("_resourceType") == "websocket"
    sent, back = _har_body(post, "_encoding"), _har_body(content, "encoding")
    shot = Shot(
        name=f"{started:%H:%M:%S}" if started else "logged",
        method="WS" if websocket else str(request.get("method", "")),
        target=str(entry.get("_target", "")),
        status=response.get("status") or None,
        reason=str(response.get("statusText", "")),
        verdict=str(entry.get("_verdict", "forwarded")),
        note=str(entry.get("_note", "")),
        started=started,
        duration=entry.get("time"),
        first_byte=(entry.get("timings") or {}).get("wait"),
        backend_url=str(request.get("url", "")),
        request=Side(headers(request), sent, request.get("bodySize") or len(sent)),
        response=Side(headers(response), back, response.get("bodySize") or len(back)),
    )
    # the log unpacks what it can, and leaves the header that says it is packed
    for side, part, how in (
        (shot.request, post, "_encoding"),
        (shot.response, content, "encoding"),
    ):
        packed = side.header("content-encoding").strip().lower() not in ("", "identity")
        unpacked = how not in part or "compression" in part or "_compression" in part
        side.decoded = packed and unpacked
    shot.response.broken = bool(content.get("_broken"))
    if entry.get("_truncated"):
        shot.request.truncated = shot.request.size > len(sent)
        shot.response.truncated = bool(content.get("_truncated"))
    if shot.verdict == Verdict.DENIED:
        try:
            rule = str(json.loads(back).get("rule", ""))
            shot.rule = "read-only" if rule == "read_only" else rule
        except (ValueError, AttributeError, RecursionError):
            pass
    return shot


def shot_of(source: object) -> Shot:
    if isinstance(source, Exchange):
        return _from_exchange(source)
    if isinstance(source, AccessEntry):
        return Shot(
            name=f"{source.time:%H:%M:%S}",
            method=source.method,
            target=source.target,
            status=source.status,
            verdict=source.verdict,
            started=source.time,
            duration=source.duration_ms,
            response=Side(size=source.size),
            request=Side([("User-Agent", source.agent)] if source.agent else []),
            captured=False,
        )
    assert isinstance(source, dict)  # noqa: S101
    return _from_har(source)


# -- bodies ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class Taken:
    """What there is to have of a body, and what must be said about it."""

    data: bytes
    cut: bool = False  # the body was longer than this
    over: bool = False  # cut because it unpacks to more than was asked for
    packed: str = ""  # the compression it still has, as prehole cannot undo it
    unpacked: bool = False


def take(side: Side, most: int) -> Taken:
    """The body, unpacked if it is compressed, but no more than `most` of what that gives."""
    encoding = side.header("content-encoding").strip().lower()
    if side.decoded or not side.body or encoding in ("", "identity"):
        return Taken(side.body, side.truncated)
    if (decoder := Decoder.for_encoding(encoding)) is None:
        return Taken(side.body, side.truncated, packed=encoding)
    out = bytearray()
    try:
        for piece in decoder.pieces(side.body):
            out += piece
            if len(out) > most:
                return Taken(bytes(memoryview(out)[:most]), cut=True, over=True, unpacked=True)
    except ValueError:
        if not out:  # it is not what its header says
            return Taken(side.body, side.truncated)
        return Taken(bytes(out), side.truncated or not decoder.begun, unpacked=True)
    return Taken(bytes(out), side.truncated or not decoder.ended, unpacked=True)


def kept_words(side: Side, taken: Taken | None = None) -> str:
    """What is missing of a body, or "" if nothing is."""
    if taken is not None and taken.over:
        return f"only the first {style.human_bytes(len(taken.data))} of it, which unpacks to more"
    if side.truncated:
        if not side.body:
            return "none of it was kept"
        of = ""
        if side.size > len(side.body) and not side.decoded:
            of = f" of {style.human_bytes(side.size)}"
        return f"only the first {style.human_bytes(len(side.body))}{of} were kept"
    if side.broken or (taken is not None and taken.cut and not side.running):
        return "it broke off before the end"
    return ""


def head_text(shot: Shot, which: str) -> str:
    """The request or status line and the headers, as they were kept."""
    if which == "request":
        first, side = f"{shot.method} {shot.target} HTTP/1.1", shot.request
    else:
        first = f"HTTP/1.1 {shot.status} {shot.reason}".rstrip() if shot.status else "no answer yet"
        side = shot.response
    return "\n".join([first, *(f"{name}: {value}" for name, value in side.headers)])


def as_text(data: bytes) -> str | None:
    """The body as text, or None if it is binary."""
    for cut in range(4):  # a cut capture may end part way through a character
        try:
            text = data[: len(data) - cut].decode("utf-8")
        except UnicodeDecodeError:
            continue
        return None if "\x00" in text else text
    return None


def body_view(side: Side) -> Text:
    """The body for reading: pretty, highlighted, and free of anything a terminal would obey."""
    if not side.size and not side.body:
        return Text("no body", style.MUTED)
    taken = take(side, _DECODED_LIMIT)
    data = taken.data
    text = None if taken.packed else as_text(data)
    if text is None:
        kind = f"{clean(taken.packed)[:20]}-compressed" if taken.packed else "binary"
        out = Text(f"{kind}, {style.human_bytes(side.size)} · b shows the bytes", style.MUTED)
        out.append(", s saves it")
        if side.truncated:
            out.append(f"\n{kept_words(side)}", style.GOLD)
        return out
    if not text:
        return Text(f"{style.human_bytes(side.size)}, not captured", style.MUTED)
    mime = side.header("content-type").lower()
    text = text.removeprefix("\ufeff").rstrip()
    lexer, read = "text", min(len(text), _SHOWN_CHARS)  # how much of it there is room for
    shortened, part = read < len(text), text[:read]
    if "json" in mime or text.lstrip()[:1] in ("{", "["):
        lexer = "json"
        if laid := indented(text, _SHOWN_CHARS):
            # one value alone can be longer than there is room for
            read = max(0, laid[1] - max(0, len(laid[0]) - _SHOWN_CHARS))
            shortened = read < len(text)
            part, text = text[:read], laid[0]
    elif "xml" in mime or "html" in mime:
        lexer = "html" if "html" in mime else "xml"
    text = clean(text[:_SHOWN_CHARS].replace("\r\n", "\n").expandtabs(2), keep="\n")
    out = Syntax(text, lexer, theme=THEME).highlight(text)
    out.rstrip()
    if side.truncated or shortened:
        shown = style.human_bytes(len(part.encode("utf-8", "replace")))
        out.append(f"\n… cut off: showing {shown}", style.GOLD)
        if side.truncated:
            out.append(f"\n{kept_words(side)}\nc copies that, s saves it", style.GOLD)
        elif taken.over:
            more = style.human_bytes(len(data))
            out.append(f" of more than {more}\nc copies it, s saves it", style.GOLD)
        else:
            full = style.human_bytes(len(data))
            out.append(f" of {full}\nc copies all, s saves it", style.GOLD)
    if not side.truncated and not taken.over and (missing := kept_words(side, taken)):
        out.append(f"\n… {missing}", style.GOLD)
    return out


def side_view(side: Side, *, note: str = "") -> Text:
    out = Text()
    for name, value in side.headers:
        out.append(clean(name), style.MUTED).append(": ", style.RIM)
        out.append(clean(value) + "\n", style.TEXT)
    if not side.headers:
        out.append("no headers captured\n", style.MUTED)
    out.append("\n")
    out.append_text(Text(note, style.MUTED) if note else body_view(side))
    return out


Laid = tuple[Text, list[Text]]  # the whole of a pane's text, and the same line by line


def laid_out(side: Side, note: str) -> Laid:
    out = side_view(side, note=note)
    # cutting a row out of a line costs as much as the line has colours, so long ones go plain
    lines = [
        Text(line.plain, style.TEXT) if len(line) > _COLOURED_LINE else line
        for line in out.split("\n", allow_blank=True)
    ]
    return out, lines


def _is_small(side: Side) -> bool:
    return len(side.body) <= _INLINE_BYTES and not take(side, _INLINE_BYTES).over


def _folds(line: str, width: int) -> list[int]:
    """Where to cut a line so that each piece fits the width."""
    if line.isascii():
        return list(range(width, len(line), width))
    cuts, used = [], 0
    for index, char in enumerate(line):
        size = get_character_cell_size(char)
        if used + size > width and used:
            cuts.append(index)
            used = 0
        used += size
    return cuts


class Body(Static):
    """Long text that only lays out the lines on screen, so its length costs next to nothing."""

    def __init__(self) -> None:
        super().__init__()
        self.text = Text()
        self.lines: list[Text] = [Text()]
        self._cells: list[int] = [0]
        self._rows: tuple[int, list[tuple[int, int, int]]] = (0, [])  # width, (line, from, to)

    def show(self, laid: Laid) -> None:
        self.text, self.lines = laid
        self._cells = [cell_len(line.plain) for line in self.lines]
        self._rows = (0, [])
        self.refresh(layout=True)

    def render(self) -> Text:
        return self.text

    def rows(self, width: int) -> list[tuple[int, int, int]]:
        width = max(2, width)
        if self._rows[0] != width:
            rows = []
            for number, (line, cells) in enumerate(zip(self.lines, self._cells, strict=True)):
                start = 0
                if cells > width:
                    for cut in _folds(line.plain, width):
                        rows.append((number, start, cut))
                        start = cut
                rows.append((number, start, len(line.plain)))
            self._rows = (width, rows)
        return self._rows[1]

    def get_content_height(self, container: Size, viewport: Size, width: int) -> int:
        return len(self.rows(width))

    def render_line(self, y: int) -> Strip:
        width, rows = self.size.width, self.rows(self.size.width)
        base = self.visual_style.rich_style
        if y >= len(rows):
            return Strip.blank(width, base)
        number, start, end = rows[y]
        line = self.lines[number]
        # slicing a Text walks all of it, so a plain line is sliced as a string
        piece = line[start:end] if line.spans else Text(line.plain[start:end], line.style)
        if self.text_selection and (span := self.text_selection.get_span(y)):
            first, last = span
            style_ = self.screen.get_component_rich_style("screen--selection")
            piece.stylize(style_, first, len(piece) if last == -1 else last)
        strip = Strip(list(piece.render(self.app.console))).adjust_cell_length(width, Style())
        return strip.apply_style(base).apply_offsets(0, y)

    def get_selection(self, selection: Selection) -> tuple[str, str]:
        rows = self.rows(self.size.width)
        shown = "\n".join(self.lines[n].plain[a:b] for n, a, b in rows)
        return selection.extract(shown), "\n"

    def selection_updated(self, selection: Selection | None) -> None:
        self.refresh()


# -- copying and sending again --------------------------------------------------------------


def _own_headers(shot: Shot, profile: Profile) -> HeaderList:
    """The client's headers worth repeating: no credentials, nothing the sender works out."""
    local = profile.local_auth.header.lower() if profile.local_auth.mode == "header" else ""
    skip = HOP_BY_HOP | {"host", "content-length", "expect", "accept-encoding", local}
    if profile.local_auth.mode == "basic":
        skip |= {"authorization"}
    return [
        (name, value)
        for name, value in shot.request.headers
        if name.lower() not in skip
        and not name.lower().startswith("sec-")
        and name.lower() != "origin"
        and MASK not in value
        and HEADER_NAME_RE.match(name)
    ]


def _body_to_repeat(shot: Shot) -> tuple[bytes, str]:
    """The request body to send again, or why it cannot be."""
    side = shot.request
    if not side.size:
        return b"", ""
    if not shot.captured or side.truncated or not side.body:
        return b"", "the body was not captured in full"
    if side.masked:
        return b"", "the body held a credential, which was masked"
    return side.body, ""


def curl_command(shot: Shot, profile: Profile, url: str, shell: Shell = Shell.bash) -> str:
    """The request as a curl command through the proxy, with the credentials as variables."""
    words = []
    if shot.method == "HEAD":
        words.append("-I")
    elif shot.method != "GET" or shot.request.size:
        words += ["-X", quote(shot.method, shell)]
    if any(c in shot.target for c in "[]{}"):
        words.append("-g")
    mode = profile.local_auth.mode
    if mode == "basic":
        user, password = (variable(f"PREHOLE_{name}", shell) for name in ("USER", "PASSWORD"))
        words += ["-u", f'"{user}:{password}"']
    elif mode == "header":
        words += ["-H", f'"{profile.local_auth.header}: {variable("PREHOLE_KEY", shell)}"']
    body, why = _body_to_repeat(shot)
    if len(body) > _COMMAND_BYTES:  # no shell takes that much
        body, why = b"", "the body is too long for a command: s saves it, for --data-binary @FILE"
    text = as_text(body) if body else ""
    notes = [why] if why else []
    if text is None:
        notes.append("the body is binary")
    headers = _own_headers(shot, profile)
    for name, value in headers:
        if name.lower() == "content-encoding" and not body.startswith(b"\x1f\x8b"):
            continue
        words += ["-H", quote(f"{name}: {value}" if value else f"{name};", shell)]
    words.append(quote(url + shot.target, shell))
    command = curl(words, text or "", shell)
    if MASK in shot.target:
        notes.append(f"put the real value where the address says {MASK}")
    return "".join(f"# {note}\n" for note in notes) + command


@contextlib.asynccontextmanager
async def repeated(
    shot: Shot,
    profile: Profile,
    url: str,
    env: dict[str, str],
    cafile: Path | None,
    *,
    timeout: aiohttp.ClientTimeout,
    decompress: bool = False,
) -> AsyncGenerator[aiohttp.ClientResponse]:
    """The request sent through the proxy once more, and what answers it."""
    body, why = _body_to_repeat(shot)
    if why:
        raise ValueError(why)
    if MASK in shot.target:
        raise ValueError("the address held a credential, which was masked")
    headers = [
        (name, value)
        for name, value in _own_headers(shot, profile)
        if name.lower() != "content-encoding" or body.startswith(b"\x1f\x8b")
    ]
    mode = profile.local_auth.mode
    if mode == "basic":
        pair = f"{env['PREHOLE_USER']}:{env['PREHOLE_PASSWORD']}".encode()
        headers.append(("Authorization", f"Basic {base64.b64encode(pair).decode()}"))
    elif mode == "header":
        headers.append((profile.local_auth.header, env["PREHOLE_KEY"]))
    context: ssl.SSLContext | bool = True
    if cafile is not None:
        context = ssl.create_default_context()
        context.load_verify_locations(cafile=cafile)
    async with (
        aiohttp.ClientSession(
            cookie_jar=aiohttp.DummyCookieJar(), trust_env=False, auto_decompress=decompress
        ) as session,
        session.request(
            shot.method,
            URL(url + shot.target, encoded=True),
            headers=headers,
            data=body or None,
            allow_redirects=False,
            ssl=context,
            timeout=timeout,
        ) as response,
    ):
        yield response


async def send_again(
    shot: Shot, profile: Profile, url: str, env: dict[str, str], cafile: Path | None
) -> tuple[int, float]:
    """Send the request through the proxy once more. Returns the status and milliseconds."""
    began = time.monotonic()
    limit = aiohttp.ClientTimeout(total=60)
    async with repeated(shot, profile, url, env, cafile, timeout=limit) as response:
        async for _ in response.content.iter_chunked(65536):
            pass
        return response.status, (time.monotonic() - began) * 1000


def _cafile(proxy: ProxyServer) -> Path | None:
    if not proxy.profile.listen.https:
        return None
    cert = proxy.profile.listen.cert
    named = Path(cert).expanduser()
    return named if named.is_file() else proxy.home.certs / f"{cert}.pem"


# -- taking it out --------------------------------------------------------------------------

_NOT_CAPTURED = "not captured: turn on “record bodies” in settings"


def _can_take(screen: DepthScreen, shot: Shot, which: str) -> bool:
    side: Side = getattr(shot, which)
    why = ""
    if not shot.captured:
        why = _NOT_CAPTURED
    elif not side.body:
        why = f"the {which} body was not kept" if side.size else f"no {which} body"
    if why:
        screen.notify(why, severity="warning", markup=False)
    return not why


def _ready(
    screen: DepthScreen,
    group: str,
    side: Side,
    make: Callable[[Taken], T],
    then: Callable[[T], object],
) -> None:
    """Make something of a body and go on with it: at once if it is small, else from a thread."""
    screen.workers.cancel_group(screen, group)  # what is asked for last is what counts
    if len(side.body) <= _QUICK and not (taken := take(side, _QUICK)).over:
        then(make(taken))
        return

    async def slowly() -> None:
        then(await asyncio.to_thread(lambda: make(take(side, _WHOLE_LIMIT))))

    screen.run_worker(slowly(), group=group, exit_on_error=False)


def copy_body(screen: DepthScreen, shot: Shot, which: str) -> None:
    """Copy one side's body: decompressed, else exactly as it was sent."""
    if not _can_take(screen, shot, which):
        return
    side: Side = getattr(shot, which)

    def copy(ready: tuple[str | None, Taken]) -> None:
        text, taken = ready
        if text is None:
            kind = "binary"
            if taken.packed:
                kind = f"{clean(taken.packed)[:20]}-compressed, which prehole cannot undo"
            screen.notify(
                f"the {which} body is {kind}: s saves it", severity="warning", markup=False
            )
            return
        about = _about(shot, side, taken)
        screen.prehole.copy(text, f"{which} body", more=about, if_refused="s saves it")

    _ready(screen, "copying", side, lambda taken: (_exact_text(taken), taken), copy)


def copy_side(screen: DepthScreen, shot: Shot, which: str) -> None:
    """Copy the first line, the headers and the body of one side."""
    if not shot.captured:
        screen.notify(_NOT_CAPTURED, severity="warning")
        return
    side: Side = getattr(shot, which)

    def make(taken: Taken) -> tuple[str, str]:
        text = _exact_text(taken)
        more = _about(shot, side, taken) if taken.data else ""
        if text is None:
            more = ". The body is binary and left out: s saves it"
        elif side.size and not taken.data:
            more = ". The body was not kept"
        return f"{head_text(shot, which)}\n\n{text or ''}", more

    def copy(ready: tuple[str, str]) -> None:
        text, more = ready
        what = f"{which} headers and body"
        screen.prehole.copy(text, what, more=more, if_refused="s saves the body")

    _ready(screen, "copying", side, make, copy)


def _exact_text(taken: Taken) -> str | None:
    """The body as text with nothing dropped, unless it was cut part way through a character."""
    if taken.packed:
        return None
    if taken.cut:
        return as_text(taken.data)
    try:
        text = taken.data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return None if "\x00" in text else text


def _about(shot: Shot, side: Side, taken: Taken) -> str:
    """What a notice adds about the body taken."""
    out = f", {style.human_bytes(len(taken.data))}"
    if missing := kept_words(side, taken):
        out = f" ({missing})"
    if side.masked:
        out += ", credentials masked"
    if shot.running:
        out += ", so far: it is still running"
    return out


def save_body(screen: DepthScreen, shot: Shot, slug: str, which: str) -> None:
    """Ask where to save one side's body, and save it."""
    side: Side = getattr(shot, which)
    if not (side.size and shot.captured) and not _can_take(screen, shot, which):
        return

    def ask(taken: Taken) -> None:
        missing = kept_words(side, taken)
        again = _ask_again(screen, shot, slug) if which == "response" and missing else None
        if not taken.data and again is None:
            _can_take(screen, shot, which)
            return
        warnings = [missing] if missing else []
        if shot.running:
            warnings = ["still running: this saves what there is so far"]
        name = suggested_name(shot.target, side.header("content-type"), which)
        if taken.packed:
            coding = clean(taken.packed)[:20]
            warnings.append(f"still {coding}-compressed, which prehole cannot undo")
            name += _PACKED.get(taken.packed, "")
        said = "; ".join(warnings)
        dialog = SaveAs(
            f"{which} body",
            free_path(default_folder(Path.home()), name),
            taken.data,
            warning=said[:1].upper() + said[1:],
            again=again,
        )

        def done(saved: str | None) -> None:
            if saved:
                # what was fetched again is whole, whatever was kept of the first
                more = f" ({said})" if said and not dialog.fetched else ""
                screen.notify(saved + more, timeout=8, markup=False)

        screen.app.push_screen(dialog, done)

    _ready(screen, "saving", side, lambda taken: taken, ask)


def _ask_again(screen: DepthScreen, shot: Shot, slug: str) -> Again | None:
    """How to get the whole of a response again: only for a read, which changes nothing."""
    proxy = screen.prehole.supervisor.proxies.get(slug)
    if (
        shot.running
        or shot.method not in READ_METHODS
        or not shot.captured
        or proxy is None
        or proxy.state is not ProxyState.RUNNING
        or _body_to_repeat(shot)[1]
        or MASK in shot.target
    ):
        return None
    limit = aiohttp.ClientTimeout(total=None, sock_connect=30, sock_read=60)
    return lambda: repeated(
        shot,
        proxy.profile,
        proxy.url,
        proxy.client_env(),
        _cafile(proxy),
        timeout=limit,
        decompress=True,
    )


# -- rules from a request -------------------------------------------------------------------

Edit = tuple[str, bool, str]  # list name, add (or else remove), rule
_EDITS = {
    ("deny", False): "Remove this rule from the deny list",
    ("read_only_allow", True): "Let this write through although read-only",
    ("allow", True): "Add to the allow list",
}


def edit(policy: Policy, edits: list[Edit]) -> None:
    """Make these changes to the lists as they are now."""
    for name, add, rule in edits:
        rules = getattr(policy, name)
        if not add:
            setattr(policy, name, [r for r in rules if r.strip() != rule])
        elif rule not in rules:
            setattr(policy, name, [*rules, rule])


def to_allow(policy: Policy, method: str, path: str, headers: dict[str, str]) -> list[Edit]:
    """Every change it takes to let this request through; ValueError if rules cannot."""
    trial, edits = policy.model_copy(deep=True), list[Edit]()
    rule = rule_for(method, path)
    while not (decision := PolicyEngine(trial).decide(method, path, headers)).allowed:
        if decision.rule == "read_only":
            step = ("read_only_allow", True, rule)
        elif decision.rule:
            step = ("deny", False, decision.rule)
        elif decision.reason == "no allow rule matches":
            step = ("allow", True, rule)
        else:
            raise ValueError(f"rules cannot allow this: {decision.reason}")
        if step in edits:
            raise ValueError(f"rules cannot allow this: {decision.reason}")
        edits.append(step)
        edit(trial, [step])
    return edits


# -- the screens ----------------------------------------------------------------------------


class Pane(VerticalScroll, can_focus=True):
    """One side of the exchange."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("left", "screen.side('request')", "the request", show=False),
        Binding("right", "screen.side('response')", "the response", show=False),
    ]

    def __init__(self, title: str, *, id: str) -> None:
        super().__init__(id=id)
        self.border_title = f" {title} "
        self._wanted: tuple[Side, str] | None = None
        self._shown: tuple[Side, str] | None = None
        self._busy = False

    def compose(self) -> ComposeResult:
        yield Body()

    def fill(self, side: Side, note: str) -> None:
        """Show a side; a large one appears when it is ready."""
        self._wanted = (side, note)
        if self._busy or self._wanted == self._shown:
            return
        body = self.query_one(Body)
        if note or _is_small(side):
            body.show(laid_out(side, note))
            self._shown = self._wanted
            return
        if self._shown is None:
            headers = side_view(Side(side.headers), note="reading the body…")
            body.show((headers, list(headers.split("\n", allow_blank=True))))
        self._busy = True
        self.run_worker(self._lay_out())

    async def _lay_out(self) -> None:
        # one at a time: what arrives meanwhile is taken up after, not on top
        while self._wanted is not None and self._wanted != self._shown:
            wanted = self._wanted
            laid = await asyncio.to_thread(laid_out, *wanted)
            self.query_one(Body).show(laid)
            self._shown = wanted
        self._busy = False


class Request(DepthScreen):
    """Request and response of one exchange."""

    DEFAULT_CSS = f"""
    Request #head {{ height: auto; padding: 0 2; margin: 1 0; }}
    Request #sides {{ layout: horizontal; height: 1fr; }}
    Request.narrow #sides {{ layout: vertical; }}
    Request.narrow #head {{ margin: 0; }}
    Request Pane {{
        width: 1fr; height: 1fr; border: round {style.RIM}; padding: 0 1;
        border-title-color: {style.MUTED}; scrollbar-size-vertical: 1;
    }}
    Request Pane:focus {{
        border: round {style.AMBER}; border-title-color: {style.TEXT}; background-tint: 0%;
    }}
    Request Pane Static {{ width: 1fr; height: auto; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("y", "copy_curl", "copy as curl"),
        Binding("c", "copy_body", "copy the body"),
        Binding("C", "copy_all", "copy headers and body"),
        Binding("s", "save", "save the body to a file"),
        Binding("a", "allow", "allow calls like this"),
        Binding("x", "refuse", "refuse calls like this"),
        Binding("p", "again", "send it again"),
        Binding("b", "bytes", "bytes"),
        Binding("space", "open_shut", "open or shut the proxy"),
        Binding("escape", "climb", "climb up"),
    ]
    KEYS = [
        ("y", "curl"),
        ("c", "copy"),
        ("s", "save"),
        ("a", "allow"),
        ("x", "refuse"),
        ("p", "resend"),
        ("b", "bytes"),
        ("escape", "up"),
    ]

    def __init__(self, slug: str, exchange: object) -> None:
        super().__init__()
        self.slug = slug
        self.source = exchange
        self.shot = shot_of(exchange)

    @property
    def crumb(self) -> str:
        return self.shot.name

    def body(self) -> Iterable[Widget]:
        yield Static(id="head")
        with Container(id="sides"):
            yield Pane("request", id="request")
            yield Pane("response", id="response")

    def on_mount(self) -> None:
        self.refresh_keys()
        self.fill()
        self.query_one("#response", Pane).focus()
        self.prehole.found("inspect")

    def on_resize(self, event: events.Resize) -> None:
        self.set_class(event.size.width < 100, "narrow")
        self.refresh_keys()  # more fit when it is wide

    def traffic(self, events: list[Event]) -> None:
        if self.is_mounted and any(e.exchange is self.source for e in events if e.exchange):
            self.shot = shot_of(self.source)
            self.fill()

    def fill(self) -> None:
        shot = self.shot
        self.query_one("#head", Static).update(self._summary())
        missing = "" if shot.captured else _NOT_CAPTURED
        self.query_one("#request", Pane).fill(shot.request, missing)
        note = missing
        if shot.running and not shot.response.headers:
            note = "still waiting for the answer…"
        self.query_one("#response", Pane).fill(shot.response, note)

    def _summary(self) -> Text:
        shot = self.shot
        path, mark, query = shot.target.partition("?")
        out = Text()
        out.append(clean(shot.method), f"bold {style.method_style(shot.method)}")
        out.append("  ").append(clean(path), f"bold {style.TEXT}")
        if mark:
            out.append("?" + clean(query), style.MUTED)
        out.append("\n")
        if shot.status is None:
            out.append("··· running" if shot.running else "no answer", style.MUTED)
        else:
            colour = style.ROSE if shot.verdict == "denied" else style.status_style(shot.status)
            out.append(f"{shot.status} {clean(shot.reason)}".rstrip(), f"bold {colour}")
        facts = []
        if shot.duration is not None:
            took = style.human_ms(shot.duration)
            if shot.first_byte is not None and shot.messages is None:
                took += f" (first byte {style.human_ms(shot.first_byte)})"
            facts.append(took)
        if shot.request.size:
            facts.append(f"↑ {style.human_bytes(shot.request.size)}")
        facts.append(f"↓ {style.human_bytes(shot.response.size)}")
        if shot.messages:
            facts.append(f"messages ↑{shot.messages[0]} ↓{shot.messages[1]}")
        if shot.started:
            facts.append(f"{shot.started:%H:%M:%S}")
        for fact in facts:
            out.append("  ·  ", style.RIM).append(fact, style.MUTED)
        if shot.verdict == "denied":
            out.append("\n⊘ refused by prehole", style.ROSE)
            why = f"rule  {shot.rule}" if shot.rule else shot.note
            if why:
                out.append(f"  ·  {clean(why)}", style.MUTED)
        elif shot.note:
            colour = style.MUTED if shot.verdict == "forwarded" else style.GOLD
            out.append(f"\n{clean(shot.note)}", colour)
        elif shot.backend_url:
            out.append(f"\n→ {clean(shot.backend_url)}", style.MUTED)
        out.no_wrap, out.overflow = True, "ellipsis"
        return out

    # -- keys

    def _say(self, message: str, **how: Any) -> None:
        self.notify(message, markup=False, **how)

    def action_copy_curl(self) -> None:
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy is None:
            return
        if self.shot.method == "WS":
            self._say("curl cannot repeat a websocket", severity="warning")
            return
        command = curl_command(self.shot, proxy.profile, proxy.url, current())
        self.prehole.copy(command, "curl command")

    def keys_now(self) -> Keys:
        # no room for space in 80 columns, where `?` still lists it
        return super().keys_now() if self.app.size.width >= 100 else self._keys_of_focus()

    @property
    def _side(self) -> str:
        """The side whose pane has the focus."""
        return "request" if self.focused and self.focused.id == "request" else "response"

    def action_side(self, which: str) -> None:
        self.query_one(f"#{which}", Pane).focus()

    def action_copy_body(self) -> None:
        copy_body(self, self.shot, self._side)

    def action_copy_all(self) -> None:
        copy_side(self, self.shot, self._side)

    def action_save(self) -> None:
        save_body(self, self.shot, self.slug, self._side)

    def action_bytes(self) -> None:
        self.app.push_screen(Bytes(self.shot, self.slug))

    def action_allow(self) -> None:
        self._add_rule(allow=True)

    def action_refuse(self) -> None:
        self._add_rule(allow=False)

    def _add_rule(self, *, allow: bool) -> None:
        method, path = self.shot.method, self.shot.target.partition("?")[0]
        headers = dict(self.shot.request.headers)
        try:
            policy = self.prehole.store.load(self.slug).policy
            rule = rule_for(method, path)
            now = PolicyEngine(policy).decide(method, path, headers)
            # a GraphQL query goes through although the path alone says no
            allowed = self.shot.verdict != "denied" if now.graphql else now.allowed
            if allow == allowed and (allow or now.rule):
                self._say(f"these are already {'allowed' if allow else 'refused'}")
                return
            if allow:
                edits = to_allow(policy, method, path, headers)
                title, yes = "allow calls like this", "allow them"
                detail = "\n\n".join(f"{_EDITS[name, add]}:\n\n  {r}" for name, add, r in edits)
            else:
                edits = [("deny", True, rule)]
                title, yes = "refuse calls like this", "refuse them"
                detail = f"Add to the deny list:\n\n  {rule}\n\nMatching requests will be refused."
        except (BadPath, StoreError, ValueError, OSError) as error:
            self._say(str(error), severity="warning")
            return

        async def answer(sure: bool | None) -> None:
            if not sure:
                return
            through = False

            def change(profile: Profile) -> Profile:
                nonlocal through
                edit(profile.policy, edits)
                if allow:
                    through = PolicyEngine(profile.policy).decide(method, path, headers).allowed
                return profile

            try:
                self.prehole.store.update(self.slug, change)
            except (StoreError, ValidationError, ValueError, OSError) as error:
                self._say(str(error), severity="error")
                return
            await self.prehole.supervisor.refresh()
            if not allow:
                self._say("rules saved", timeout=2)
            elif through:
                self._say("rules saved: these are allowed now", timeout=2)
            else:
                self._say(
                    "rules saved, but they changed meanwhile: still refused, press a again",
                    severity="warning",
                )
            self.prehole.found("rule-from-request")

        self.app.push_screen(Confirm(title, detail, yes), answer)

    def action_again(self) -> None:
        shot = self.shot
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy is None or proxy.state is not ProxyState.RUNNING:
            self._say("this proxy is shut", severity="warning")
            return
        if shot.method == "WS":
            self._say("a websocket cannot be sent again", severity="warning")
            return
        if shot.method in READ_METHODS:
            self._send()
            return

        def answer(sure: bool | None) -> None:
            if sure:
                self._send()

        detail = (
            f"{shot.method} {clean(shot.target)[:200]}\n\n"
            "This is not a read: the backend may change something."
        )
        self.app.push_screen(Confirm("send it again", detail, "send it"), answer)

    @work(group="again")
    async def _send(self) -> None:
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy is None:
            return
        try:
            status, took = await send_again(
                self.shot, proxy.profile, proxy.url, proxy.client_env(), _cafile(proxy)
            )
        except (TimeoutError, aiohttp.ClientError, OSError, ValueError) as error:
            why = str(error) if isinstance(error, ValueError) else type(error).__name__
            self._say(f"not sent: {why}", severity="warning")
            return
        self._say(f"sent again: {status} in {style.human_ms(took)}", timeout=3)
        self.prehole.found("send-again")


class Hex(ScrollView, can_focus=True):
    """Bytes in rows of sixteen (eight when narrow), drawn as they are looked at."""

    DEFAULT_CSS = f"""
    Hex {{
        height: 1fr; margin: 1 1 0 1; border: round {style.RIM}; padding: 0 1;
        border-title-color: {style.MUTED}; scrollbar-size-vertical: 1;
    }}
    Hex:focus {{ border: round {style.AMBER}; background-tint: 0%; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("up,k", "scroll_up", "up", show=False),
        Binding("down,j", "scroll_down", "down", show=False),
        Binding("left", "screen.side('request')", "the request", show=False),
        Binding("right", "screen.side('response')", "the response", show=False),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.data = b""

    def set_data(self, data: bytes, title: str) -> None:
        self.data = data
        self.border_title = f" {title} "
        self._measure()
        self.scroll_to(y=0, animate=False, immediate=True)
        self.refresh()

    @property
    def per_row(self) -> int:
        return 16 if self.scrollable_content_region.width >= 76 else 8

    def _measure(self) -> None:
        self.virtual_size = Size(0, -(-len(self.data) // self.per_row))

    def on_resize(self) -> None:
        self._measure()

    def render_line(self, y: int) -> Strip:
        width, size = self.scrollable_content_region.width, self.per_row
        start = (y + self.scroll_offset.y) * size
        base = self.rich_style
        chunk = self.data[start : start + size]
        if not chunk:
            if not self.data and y == 0:
                empty = Segment("no bytes here", Style(color=style.MUTED))
                return Strip([empty]).adjust_cell_length(width).apply_style(base)
            return Strip.blank(width, base)

        def colour(byte: int) -> Style:
            if byte == 0:
                return Style(color=style.RIM)
            if byte in (9, 10, 13, 32):
                return Style(color=style.MUTED)
            if 32 < byte < 127:
                return Style(color=style.TEXT)
            return Style(color=style.VIOLET)

        segments = [Segment(f"{start:08x}  ", Style(color=style.MUTED))]
        for i in range(size):
            gap = "  " if i == size // 2 - 1 else " "
            if i < len(chunk):
                segments.append(Segment(f"{chunk[i]:02x}{gap}", colour(chunk[i])))
            else:
                segments.append(Segment("  " + gap))
        segments.append(Segment(" "))
        for byte in chunk:
            glyph = chr(byte) if 32 <= byte < 127 else "·"
            segments.append(Segment(glyph, colour(byte)))
        return Strip(segments).adjust_cell_length(width).apply_style(base)


class Bytes(DepthScreen):
    """The bottom."""

    DEFAULT_CSS = f"""
    Bytes #bedrock {{ height: 1; text-align: center; color: {style.MUTED}; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("c", "copy_body", "copy the body"),
        Binding("C", "copy_all", "copy headers and body"),
        Binding("s", "save", "save the body to a file"),
        Binding("tab", "swap", "the other side"),
        Binding("space", "open_shut", "open or shut the proxy"),
        Binding("escape,b", "climb", "climb up"),
    ]
    KEYS = [("c", "copy"), ("s", "save"), ("←→", "request / response"), ("escape", "up")]

    def __init__(self, shot: Shot, slug: str) -> None:
        super().__init__()
        self.shot = shot
        self.slug = slug
        self.side = "response" if shot.response.body else "request"

    @property
    def crumb(self) -> str:
        return "bytes"

    def body(self) -> Iterable[Widget]:
        yield Hex()
        yield Static("bedrock. it's just bytes from here.", id="bedrock")

    def on_mount(self) -> None:
        self.refresh_keys()
        self._fill()
        self.query_one(Hex).focus()
        self.prehole.found("bedrock")

    def _fill(self) -> None:
        side: Side = getattr(self.shot, self.side)
        taken = take(side, _DECODED_LIMIT)
        data = taken.data
        title = f"{self.side} body · {style.human_bytes(len(data))}"
        if taken.unpacked:
            title += " after decompression"
        if taken.over:
            title += ", the first part"
        elif side.truncated:
            title += f" (the first part of {style.human_bytes(side.size)})"
        self.query_one(Hex).set_data(data, title)

    def action_swap(self) -> None:
        self.action_side("request" if self.side == "response" else "response")

    def action_side(self, which: str) -> None:
        if which != self.side:
            self.side = which
            self._fill()

    def action_copy_body(self) -> None:
        copy_body(self, self.shot, self.side)

    def action_copy_all(self) -> None:
        copy_side(self, self.shot, self.side)

    def action_save(self) -> None:
        save_body(self, self.shot, self.slug, self.side)

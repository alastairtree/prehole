"""Every setting of a profile that has no home elsewhere, in plain words."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar, cast

from pydantic import ValidationError
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, VerticalScroll
from textual.message import Message
from textual.timer import Timer
from textual.widget import Widget
from textual.widgets import Button, Input, Select, Static, TextArea

from prehole import DOCS_URL, style
from prehole.profile import Profile
from prehole.store import StoreError
from prehole.tui.stops import ARROWS, Lines, Pick
from prehole.tui.toggle import Toggle, flat
from prehole.tui.traffic import clean
from prehole.tui.tunnel import PasteInput, TunnelPanel
from prehole.tunnel.command import looks_like_ssh, parse_where

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp
    from prehole.tui.base import Keys


@dataclass(frozen=True)
class Kind:
    """How a value is shown in a text box, and read back from it."""

    show: Callable[[Any], str]
    read: Callable[..., Any]  # a table is also given what it was before
    lines: bool = False  # an entry per line, in a box of its own
    table: bool = False  # read with the old value, to keep the entries left alone
    separator: str = ""  # what a part must not hold, as it would be split there


_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _pairs(separator: str) -> Kind:
    def show(value: dict[str, str]) -> str:
        return " ;; ".join(f"{k}{separator}{x}" for k, x in value.items())

    def read(text: str, old: dict[str, str]) -> dict[str, str]:
        # an entry left as it was shown keeps its exact value, spaces and all
        kept = {show({k: x}).strip(): (k, x) for k, x in old.items()}
        out = {}
        for part in filter(None, (p.strip() for p in text.split(";;"))):
            if part in kept:
                name, value = kept[part]
            else:
                name, found, value = part.partition(separator)
                if not found:
                    raise ValueError(f"write it as name{separator}value, with ;; between several")
                name, value = name.strip(), value.strip()
            out[name] = value
        return out

    return Kind(show, read, table=True, separator=";;")


def _lines(
    shown: str, separators: str, name_ok: re.Pattern[str] | None = None, *, fold: bool = False
) -> Kind:
    """A table as `name<shown>value` lines, split at the first of `separators`.

    With `fold`, names that differ only in case are the same name.
    """
    split = re.compile(f"[{separators}]")

    def show(value: dict[str, str]) -> str:
        return "\n".join(f"{k}{shown}{x}" for k, x in value.items())

    def read(text: str, old: dict[str, str]) -> dict[str, str]:
        # a line left as it was shown keeps its exact name and value, spaces and all
        kept = {show({k: x}): (k, x) for k, x in old.items()}
        out: dict[str, str] = {}
        seen: set[str] = set()
        for number, line in enumerate(text.split("\n"), 1):
            if not line.strip():
                continue
            if line in kept:
                name, value = kept[line]
            else:
                parts = split.split(line, maxsplit=1)
                name = parts[0].strip()
                if len(parts) < 2 or not name:
                    raise ValueError(f"line {number}: write it as NAME{shown}value")
                if name_ok and not name_ok.fullmatch(name):
                    raise ValueError(f"line {number}: a name has only letters, digits and _")
                value = parts[1].strip()
            same = name.lower() if fold else name
            if same in seen:
                raise ValueError(f"line {number}: {name} is there twice")
            seen.add(same)
            out[name] = value
        return out

    return Kind(show, read, lines=True, table=True)


def _unshowable(kind: Kind, value: Any) -> str:
    """Why a value cannot be written into its box and read back as it is, or ""."""
    if isinstance(value, dict):
        parts = [*value, *value.values()]
    elif isinstance(value, list):
        parts = value
    else:
        parts = [value]
    for part in (p for p in parts if isinstance(p, str)):
        if "\n" in part or "\r" in part:
            return "holds a line break"
        if clean(part) != part:
            return "holds a control or hidden character"
        if kind.separator and kind.separator in part:
            return f"holds {kind.separator}"
    return ""


def _number(cast_to: type[int] | type[float]) -> Kind:
    def read(text: str) -> float:
        try:
            return cast_to(text.strip())
        except ValueError:
            raise ValueError("this needs to be a number") from None

    return Kind(lambda v: f"{v:g}" if isinstance(v, float) else str(v), read)


TEXT = Kind(str, str.strip)
WHOLE = _number(int)
DECIMAL = _number(float)
WORDS = Kind(" ".join, lambda t: t.replace(",", " ").split())
HEADER_LINES = _lines(": ", ":=", fold=True)
ENV_LINES = _lines("=", "=", _ENV_NAME)
PARAMS = _pairs("=")

Choices = list[tuple[str, Any]]


@dataclass(frozen=True)
class Setting:
    path: str  # "listen.port"
    label: str
    help: str
    kind: Kind = TEXT
    choices: Choices | None = None
    switch: bool = False


def S(path: str, label: str, help: str, kind: Kind = TEXT, **more: Any) -> Setting:
    return Setting(path, label, help, kind, **more)


def B(path: str, label: str, help: str) -> Setting:
    return Setting(path, label, help, switch=True)


GROUPS: list[tuple[str, list[Setting]]] = [
    (
        "this proxy",
        [
            S("name", "name", "what it is called here"),
            S("url", "backend address", "requests go to this address"),
            B("enabled", "open", "listen whenever prehole runs"),
            S("notes", "notes", "anything worth remembering"),
        ],
    ),
    (
        "local port",
        [
            S("listen.port", "port", "0 picks a free one each start", WHOLE),
            B("listen.external", "other machines", "let other computers connect"),
            B("listen.https", "https", "serve the local port over TLS"),
            S("listen.cert", "certificate", "auto, a name in certs/, or a PEM path"),
            S("listen.key", "private key", "only with a PEM path"),
        ],
    ),
    (
        "local credentials",
        [
            S(
                "local_auth.mode",
                "tools sign in with",
                "what a tool must present here",
                choices=[
                    ("username and password", "basic"),
                    ("a key in a header", "header"),
                    ("nothing", "none"),
                ],
            ),
            S("local_auth.header", "key header", "the header that carries the key"),
            B("local_auth.websocket_message", "websocket message", "accept it in the first one"),
        ],
    ),
    (
        "talking to the backend",
        [
            B("backend.verify_tls", "check certificate", "refuse an unproven backend"),
            S("backend.ca_file", "extra CA file", "also trust the certificates in this PEM"),
            B("backend.rewrite_urls", "rewrite addresses", "backend links become local ones"),
            S(
                "backend.strip_cookies",
                "drop cookies",
                "keep the backend's cookies from tools",
                choices=[("when prehole signs", None), ("always", True), ("never", False)],
            ),
            B("backend.mask_credentials", "mask echoes", "blank a credential sent back"),
            S("backend.connect_timeout", "connect timeout", "seconds to wait", DECIMAL),
        ],
    ),
    (
        "send from another machine",
        [
            S("tunnel.via", "send from", "me@server, or paste an ssh command; empty: here"),
            S("tunnel.key_file", "ssh key", "a private key, besides your usual ones"),
            S("tunnel.jump", "jump through", "machines on the way, like ssh -J"),
            B("tunnel.sign_in", "sign-in too", "fetch tokens from there as well"),
        ],
    ),
    (
        "headers",
        [
            S(
                "headers.set",
                "add headers",
                "one Name: value per line; a secret is {secret:NAME}",
                HEADER_LINES,
            ),
            S("headers.remove", "remove headers", "names, separated by spaces", WORDS),
        ],
    ),
    (
        "single sign-on",
        [
            S("oauth.issuer", "provider", "its endpoints are found from here"),
            S("oauth.client_id", "client id", "how prehole is registered there"),
            S(
                "oauth.flow",
                "sign-in style",
                "a person in a browser, or a machine",
                choices=[("browser", "browser"), ("client credentials", "client_credentials")],
            ),
            S("oauth.scopes", "scopes", "separated by spaces", WORDS),
            S("oauth.audience", "audience", "only if the provider wants one"),
            S(
                "oauth.send",
                "send which token",
                "what the backend is given",
                choices=[("access token", "access_token"), ("id token", "id_token")],
            ),
            S("oauth.extra_params", "extra parameters", "name=value ;; …", PARAMS),
            S("oauth.authorize_url", "authorize address", "only if not discovered"),
            S("oauth.token_url", "token address", "only if not discovered"),
            S(
                "oauth.redirect_host",
                "callback host",
                "as registered with the provider",
                choices=[("127.0.0.1", "127.0.0.1"), ("localhost", "localhost")],
            ),
            S("oauth.redirect_port", "callback port", "where the browser comes back", WHOLE),
            S("oauth.redirect_path", "callback path", "starts with /"),
        ],
    ),
    (
        "logs",
        [
            B("logging.access", "request log", "one line for each request"),
            B("logging.bodies", "record bodies", "full traffic, kept on this machine"),
            S("logging.max_mb", "size limit", "megabytes per file", DECIMAL),
            S("logging.keep_days", "keep for", "days", WHOLE),
        ],
    ),
    (
        "variables for tools",
        [
            S(
                "client.env",
                "extra variables",
                "prehole env and prehole exec set these too, besides the recipe's own",
                ENV_LINES,
            ),
            S(
                "client.exec_env",
                "only for exec",
                "just for the command prehole exec runs: too far-reaching for a shell",
                ENV_LINES,
            ),
        ],
    ),
]

# a line under a group's heading
NOTES = {
    "variables for tools": "e.g. MY_API_URL={url}   also {host} {port} {user} {password} {key}"
}

_REFERENCE = DOCS_URL + "reference/configuration/"


def section_of(path: str) -> str:
    """The table of the profile file a setting is in, "" for the top level."""
    return path.rpartition(".")[0].partition(".")[0]


def anchor_of(path: str) -> str:
    """The id of a setting, or a section, on the configuration page."""
    return path.replace(".", "-").replace("_", "-") or "top-level"


def docs_url(anchor: str = "") -> str:
    return f"{_REFERENCE}#{anchor}" if anchor else _REFERENCE


class DocsLink(Static):
    """A few words that open the docs when clicked."""

    class Asked(Message):
        def __init__(self, anchor: str) -> None:
            super().__init__()
            self.fragment = anchor

    def __init__(self, anchor: str, label: str = "docs ↗", **more: Any) -> None:
        super().__init__(Text(label), **more)
        self.fragment = anchor

    def on_click(self) -> None:
        self.post_message(self.Asked(self.fragment))


def plain(error: ValidationError) -> str:
    """The first thing pydantic found wrong, without its jargon."""
    first = error.errors(include_url=False)[0]
    message = str(first["msg"]).removeprefix("Value error, ").removeprefix("Input ")
    return message[:1].lower() + message[1:]


class Field(Horizontal):
    """A label, its control, and a line of help that turns into the error."""

    def __init__(self, setting: Setting, value: Any, file: str) -> None:
        super().__init__(classes="field")
        self.setting = setting
        self.value = value
        self.file = file  # where to edit what a box cannot hold
        self.locked = ""  # why the box cannot be typed in
        self.shown = ""  # what a text box was last given
        self.fading: Timer | None = None  # about to take "saved" away
        self.problem = False  # the help line holds an error
        if self.is_text:
            self.shown = self._display(value)
            self.locked = _unshowable(setting.kind, value)

    @property
    def is_text(self) -> bool:
        return self.setting.choices is None and not self.setting.switch

    def _display(self, value: Any) -> str:
        return clean(self.setting.kind.show(value), keep="\n")

    def compose(self) -> ComposeResult:
        s = self.setting
        yield Static(Text(s.label), classes="label")
        control: Widget
        keys = SettingsTab.FIELD_KEYS
        if s.switch:
            control, keys = Toggle(bool(self.value)), SettingsTab.CHOICE_KEYS
        elif s.choices is not None:
            index = next((i for i, c in enumerate(s.choices) if c[1] == self.value), 0)
            control = Pick(
                [(label, i) for i, (label, _) in enumerate(s.choices)],
                value=index,
                allow_blank=False,
                compact=True,
            )
            keys = SettingsTab.CHOICE_KEYS
        elif s.kind.lines:
            control = Lines(self.shown, soft_wrap=False, tab_behavior="focus", compact=True)
            control.disabled = bool(self.locked)
            keys = SettingsTab.LINES_KEYS
        else:
            box = PasteInput if s.path == "tunnel.via" else Input
            control = flat(box(self.shown, select_on_focus=False))
            control.disabled = bool(self.locked)
        control.__dict__["KEYS"] = keys
        yield control
        yield Static(self._resting(), classes="help")

    def _resting(self) -> Text:
        if not self.locked:
            return Text(self.setting.help)
        where = f"edit {self.setting.path} in {self.file}"
        return Text(f"{self.locked}: {where}", style.GOLD)

    def _write(self, message: str, colour: str) -> None:
        self.query_one(".help", Static).update(Text(clean(message), colour))

    def say(self, message: str, colour: str) -> None:
        if self.fading is not None:  # an earlier "saved" must not take this away
            self.fading.stop()
        self.problem = colour == style.ROSE
        self._write(message, colour)

    def rest(self) -> None:
        self.problem = False
        self.query_one(".help", Static).update(self._resting())

    def _box(self) -> Input | TextArea:
        return self.query_one(TextArea) if self.setting.kind.lines else self.query_one(Input)

    def _typed(self) -> str:
        box = self._box()
        return box.text if isinstance(box, TextArea) else box.value

    def show(self, value: Any) -> None:
        """Take up a value saved elsewhere."""
        if value == self.value:
            return
        self.value = value
        s = self.setting
        with self.prevent(Select.Changed, Input.Changed, TextArea.Changed):
            if s.switch:
                self.query_one(Toggle).set(bool(value))
            elif s.choices is not None:
                index = next((i for i, c in enumerate(s.choices) if c[1] == value), 0)
                self.query_one(Select).value = index
            else:
                self.shown = self._display(value)
                self.locked = _unshowable(s.kind, value)
                box = self._box()
                if isinstance(box, TextArea):
                    box.text = self.shown
                else:
                    box.value = self.shown
                box.disabled = bool(self.locked)  # not read-only: keys typed there would act
                self.rest()

    @property
    def edited(self) -> bool:
        """Whether a text box holds something the person typed and has not saved."""
        if not self.is_text or self.locked or not self.query("Input, TextArea"):
            return False
        return self._typed() != self.shown

    def saved(self, value: Any) -> None:
        self.value = value
        if self.is_text:
            self.shown = self._typed()

    def current(self) -> Any:
        s = self.setting
        if s.switch:
            return self.query_one(Toggle).value
        if s.choices is not None:
            return s.choices[cast("int", self.query_one(Select).value)][1]
        if s.kind.table:
            return s.kind.read(self._typed(), self.value)
        return s.kind.read(self._typed())


def _get(data: dict[str, Any], path: str) -> Any:
    for part in path.split("."):
        data = data[part]
    return data


class SettingsTab(VerticalScroll, can_focus=True):
    """Grouped fields, saved as you leave each one."""

    DEFAULT_CSS = f"""
    SettingsTab {{ padding: 0 1; scrollbar-size-vertical: 1; }}
    SettingsTab:focus {{ background-tint: 0%; }}
    SettingsTab .group {{ margin-top: 1; height: 1; }}
    SettingsTab .group.first {{ margin-top: 0; }}
    SettingsTab .group Static {{ width: auto; margin-right: 3; color: {style.MUTED}; }}
    SettingsTab .group .title {{ color: {style.AMBER}; text-style: bold; }}
    SettingsTab DocsLink:hover {{ color: {style.AMBER}; }}
    SettingsTab .note {{ color: {style.MUTED}; height: auto; }}
    SettingsTab #where {{
        dock: bottom; height: 1; width: 1fr; text-align: right; color: {style.MUTED};
    }}
    SettingsTab .field {{ height: auto; min-height: 1; }}
    SettingsTab #delete-row {{ height: 1; }}
    SettingsTab #delete-proxy {{ width: auto; color: {style.ROSE}; }}
    SettingsTab #delete-proxy:focus {{ background: {style.ROSE}; color: {style.BG}; }}
    SettingsTab .label {{ width: 20; color: {style.TEXT}; }}
    SettingsTab .help {{ width: 1fr; height: auto; color: {style.MUTED}; padding-left: 2; }}
    SettingsTab Input, SettingsTab Select {{ width: 40; }}
    SettingsTab .field.-at .label {{ color: {style.AMBER}; }}
    SettingsTab SelectCurrent {{ background: {style.PANEL}; }}
    SettingsTab Select:focus > SelectCurrent {{ background: {style.RIM}; background-tint: 0%; }}
    SettingsTab Toggle {{ margin-right: 32; }}
    SettingsTab.narrow .label {{ width: 18; }}
    SettingsTab.narrow Input, SettingsTab.narrow Select {{ width: 1fr; }}
    SettingsTab.narrow Toggle {{ margin-right: 1; }}
    SettingsTab.narrow .field {{
        layout: grid; grid-size: 2; grid-columns: 18 1fr; grid-rows: auto;
    }}
    SettingsTab.narrow .help {{ column-span: 2; padding-left: 18; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("k,f1", "docs", "docs for this setting"),
        Binding("ctrl+s", "save", "save this box", show=False),
        Binding("enter", "screen.step(1)", "into the page", show=False),
        *ARROWS,
    ]
    KEYS: ClassVar[Keys] = [
        ("←→", "tabs"),
        ("↑↓", "settings"),
        ("k", "docs"),
        ("escape", "climb up"),
    ]
    # in a text field `k` is typed, so f1 is the one offered there
    FIELD_KEYS: ClassVar[Keys] = [
        ("enter", "apply"),
        ("tab", "next"),
        ("f1", "docs"),
        ("escape", "apply, leave"),
    ]
    CHOICE_KEYS: ClassVar[Keys] = [
        ("enter", "apply"),
        ("tab", "next"),
        ("k", "docs"),
        ("escape", "apply, leave"),
    ]
    LINES_KEYS: ClassVar[Keys] = [
        ("tab", "save, next"),
        ("ctrl+s", "save"),
        ("f1", "docs"),
        ("escape", "save, leave"),
    ]

    def __init__(self, slug: str) -> None:
        super().__init__()
        self.slug = slug
        self.last: Field | None = None  # what the docs key is about

    @property
    def prehole(self) -> PreholeApp:
        return cast("PreholeApp", self.app)

    def primary(self) -> Widget:
        return self

    def _data(self) -> dict[str, Any] | None:
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        return None if proxy is None else proxy.profile.model_dump(by_alias=True)

    def compose(self) -> ComposeResult:
        data = self._data()
        if data is None:
            return
        shown = 0
        for title, settings in GROUPS:
            if title == "single sign-on" and data.get("oauth") is None:
                continue
            section = section_of(settings[0].path)
            with Horizontal(classes="group" if shown else "group first"):
                yield Static(Text(title), classes="title")
                yield Static(Text(f"[{section}]" if section else "top level"), classes="section")
                yield DocsLink(anchor_of(section))
            shown += 1
            if note := NOTES.get(title):
                yield Static(Text(note), classes="note")
            for setting in settings:
                value = _get(data, setting.path)
                yield Field(setting, value, f"profiles/{self.slug}.toml")
            if section == "tunnel":
                yield TunnelPanel(self.slug)
        with Horizontal(classes="group"):
            yield Static(Text("the end"), classes="title")
        with Horizontal(id="delete-row"):
            yield Button(self._delete_label(), id="delete-proxy", compact=True)
            yield Static(Text("its settings, secrets and sign-in; asks first"), classes="help")
        yield DocsLink("", "settings reference ↗", id="where")

    def on_resize(self, event: events.Resize) -> None:
        self.set_class(event.size.width < 100, "narrow")

    def _delete_label(self) -> Text:
        from prehole.tui.card import shorten

        proxy = self.prehole.supervisor.proxies.get(self.slug)
        return Text(f"delete {shorten(clean(proxy.profile.name), 40) if proxy else ''} proxy")

    def refresh_view(self) -> None:
        data = self._data()
        if data is None:
            return
        label = self._delete_label()  # it may have been renamed
        for button in self.query("#delete-proxy").results(Button):
            if str(button.label) != label.plain:
                button.label = label
        for field in self.query(Field):
            if field.edited or (field.has_pseudo_class("focus-within") and not field.is_text):
                continue
            if field.setting.path.startswith("oauth.") and data.get("oauth") is None:
                continue
            if field.children:  # a field on its way out has nothing to show in
                field.show(_get(data, field.setting.path))
        for panel in self.query(TunnelPanel):
            panel.show()

    async def apply(self, field: Field) -> bool:
        """Save one field if it changed; say what is wrong in place if it cannot be."""
        path = field.setting.path
        if field.is_text and not field.edited:
            field.rest()  # an untouched box must not undo a change made elsewhere
            return True
        try:
            value = field.current()
            # a pasted ssh command says the key and the jump too
            where = parse_where(value) if path == "tunnel.via" and value else None
            command = where is not None and looks_like_ssh(value.strip())
            if where:
                value = where.via
            if not field.is_text and value == field.value:
                return True  # a list saying what it already showed, as it does when built

            def change(profile: Profile) -> Profile | None:
                data = profile.model_dump(by_alias=True)
                *parents, leaf = path.split(".")
                target = data
                for part in parents:
                    target = target[part]
                before = dict(target)
                target[leaf] = value
                if where:
                    if where.via.startswith("socks5:"):
                        target.update(key_file="", jump="")
                    if command:  # a whole command says all of it, what it leaves out too
                        target.update(key_file=where.key_file, jump=where.jump)
                if target == before:
                    return None
                return Profile.model_validate(data)

            self.prehole.store.update(self.slug, change)
        except ValidationError as error:
            field.say(f"not saved: {plain(error)}", style.ROSE)
            self._reveal(field)
            return False
        except (ValueError, StoreError, OSError) as error:
            field.say(f"not saved: {error}", style.ROSE)
            self._reveal(field)
            return False
        field.saved(value)
        if where:  # the box may hold the whole command: show what was made of it
            field.value = None
            field.show(value)
        await self.prehole.supervisor.refresh()
        if where:
            self.refresh_view()
        field.say("✓ saved", style.TEAL)
        field.fading = self.set_timer(2.5, field.rest)
        return True

    async def save_pending(self) -> str | None:
        """Save what was typed and not yet saved; say what could not be."""
        for field in self.query(Field):
            if field.edited and not await self.apply(field):
                return f"{field.setting.label} has a value that could not be saved."
        return None

    def _field_of(self, widget: Widget) -> Field | None:
        return next((n for n in widget.ancestors_with_self if isinstance(n, Field)), None)

    async def on_toggle_changed(self, event: Toggle.Changed) -> None:
        if field := self._field_of(event.toggle):
            await self.apply(field)

    async def on_select_changed(self, event: Select.Changed) -> None:
        if field := self._field_of(event.select):
            await self.apply(field)

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        if field := self._field_of(event.input):
            await self.apply(field)

    def on_descendant_focus(self, event: events.DescendantFocus) -> None:
        if field := self._field_of(event.widget):
            field.add_class("-at")  # Textual's own :focus-within stays where it was first
            self.last = field
            self._point(field, typing=field.is_text)
            self._reveal(field)

    async def on_descendant_blur(self, event: events.DescendantBlur) -> None:
        if not (field := self._field_of(event.widget)):
            return
        field.remove_class("-at")
        if self.last is field:
            self._point(field, typing=False)
        if isinstance(event.widget, Input | TextArea):
            await self.apply(field)

    def _reveal(self, field: Field) -> None:
        """Scroll a field, its help too, clear of the line docked at the bottom."""

        def scroll() -> None:
            if not field.has_pseudo_class("focus-within") or not (where := self.query("#where")):
                return
            under = field.region.bottom - where.first().region.y
            if under > 0:
                self.scroll_relative(y=under, animate=False, force=True)

        self.call_after_refresh(scroll)

    def _point(self, field: Field, *, typing: bool) -> None:
        """Say in the corner what the setting is called in the file, and where to read on."""
        path = field.setting.path
        if where := self.query("#where"):
            link = where.first(DocsLink)
            link.fragment = anchor_of(path)
            key = "f1" if typing else "k"
            link.update(Text.assemble((path, style.TEXT), f"   {key} docs ↗"))

    async def action_save(self) -> None:
        if (focused := self.screen.focused) and (field := self._field_of(focused)):
            await self.apply(field)

    def action_docs(self) -> None:
        self.open_docs(anchor_of(self.last.setting.path) if self.last else "")

    def on_button_pressed(self) -> None:
        from prehole.tui.card import remove

        remove(self.prehole, self.slug)

    def on_docs_link_asked(self, event: DocsLink.Asked) -> None:
        self.open_docs(event.fragment)

    def open_docs(self, anchor: str) -> None:
        self.prehole.show_page(docs_url(anchor))

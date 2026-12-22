"""Every setting of a profile that has no home elsewhere, in plain words."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar, cast

from pydantic import ValidationError
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widget import Widget
from textual.widgets import Input, Select, Static

from prehole import style
from prehole.profile import Profile
from prehole.store import StoreError
from prehole.tui.toggle import Toggle, flat
from prehole.tui.traffic import clean

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp
    from prehole.tui.base import Keys


@dataclass(frozen=True)
class Kind:
    """How a value is shown in a text box, and read back from it."""

    show: Callable[[Any], str]
    read: Callable[[str], Any]


def _pairs(separator: str) -> Kind:
    def read(text: str) -> dict[str, str]:
        out = {}
        for part in filter(None, (p.strip() for p in text.split(";;"))):
            name, found, value = part.partition(separator)
            if not found:
                raise ValueError(f"write it as name{separator}value, with ;; between several")
            out[name.strip()] = value.strip()
        return out

    return Kind(lambda v: " ;; ".join(f"{k}{separator}{x}" for k, x in v.items()), read)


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
HEADERS = _pairs(": ")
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
        "headers",
        [
            S("headers.set", "add headers", "Name: {secret:NAME} ;; …  no real secrets", HEADERS),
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
        "tools",
        [S("client.env", "variables", "NAME={url} ;; … {user} {password} {key}", _pairs("="))],
    ),
]


def plain(error: ValidationError) -> str:
    """The first thing pydantic found wrong, without its jargon."""
    first = error.errors(include_url=False)[0]
    message = str(first["msg"]).removeprefix("Value error, ").removeprefix("Input ")
    return message[:1].lower() + message[1:]


class Field(Horizontal):
    """A label, its control, and a line of help that turns into the error."""

    def __init__(self, setting: Setting, value: Any) -> None:
        super().__init__(classes="field")
        self.setting = setting
        self.value = value
        self.shown = ""  # what a text box was last given
        if setting.choices is None and not setting.switch:
            self.shown = clean(setting.kind.show(value))

    def compose(self) -> ComposeResult:
        s = self.setting
        yield Static(Text(s.label), classes="label")
        control: Widget
        if s.switch:
            control = Toggle(bool(self.value))
        elif s.choices is not None:
            index = next((i for i, c in enumerate(s.choices) if c[1] == self.value), 0)
            control = Select(
                [(label, i) for i, (label, _) in enumerate(s.choices)],
                value=index,
                allow_blank=False,
                compact=True,
            )
        else:
            control = flat(Input(self.shown, select_on_focus=False))
        control.__dict__["KEYS"] = SettingsTab.FIELD_KEYS
        yield control
        yield Static(Text(s.help), classes="help")

    def say(self, message: str, colour: str) -> None:
        self.query_one(".help", Static).update(Text(clean(message), colour))

    def rest(self) -> None:
        self.say(self.setting.help, style.MUTED)

    def show(self, value: Any) -> None:
        """Take up a value saved elsewhere."""
        if value == self.value:
            return
        self.value = value
        s = self.setting
        with self.prevent(Select.Changed, Input.Changed):
            if s.switch:
                self.query_one(Toggle).set(bool(value))
            elif s.choices is not None:
                index = next((i for i, c in enumerate(s.choices) if c[1] == value), 0)
                self.query_one(Select).value = index
            else:
                self.shown = self.query_one(Input).value = clean(s.kind.show(value))

    @property
    def edited(self) -> bool:
        """Whether a text box holds something the person typed and has not saved."""
        boxes = self.query(Input)
        return bool(boxes) and self.setting.choices is None and boxes.first().value != self.shown

    def current(self) -> Any:
        s = self.setting
        if s.switch:
            return self.query_one(Toggle).value
        if s.choices is not None:
            return s.choices[cast("int", self.query_one(Select).value)][1]
        return s.kind.read(self.query_one(Input).value)


def _get(data: dict[str, Any], path: str) -> Any:
    for part in path.split("."):
        data = data[part]
    return data


class SettingsTab(VerticalScroll, can_focus=True):
    """Grouped fields, saved as you leave each one."""

    DEFAULT_CSS = f"""
    SettingsTab {{ padding: 0 1; scrollbar-size-vertical: 1; }}
    SettingsTab:focus {{ background-tint: 0%; }}
    SettingsTab .group {{ color: {style.AMBER}; text-style: bold; margin-top: 1; height: 1; }}
    SettingsTab .group.first {{ margin-top: 0; }}
    SettingsTab .field {{ height: auto; min-height: 1; }}
    SettingsTab .label {{ width: 20; color: {style.TEXT}; }}
    SettingsTab .help {{ width: 1fr; height: auto; color: {style.MUTED}; padding-left: 2; }}
    SettingsTab Input, SettingsTab Select {{ width: 40; }}
    SettingsTab .field:focus-within .label {{ color: {style.AMBER}; }}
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
    KEYS: ClassVar[Keys] = [("tab", "next setting"), ("1", "traffic"), ("escape", "climb up")]
    FIELD_KEYS: ClassVar[Keys] = [
        ("enter", "apply"),
        ("tab", "next"),
        ("escape", "apply, leave"),
    ]

    def __init__(self, slug: str) -> None:
        super().__init__()
        self.slug = slug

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
            yield Static(title, classes="group" if shown else "group first")
            shown += 1
            for setting in settings:
                yield Field(setting, _get(data, setting.path))

    def on_resize(self, event: events.Resize) -> None:
        self.set_class(event.size.width < 100, "narrow")

    def refresh_view(self) -> None:
        data = self._data()
        if data is None:
            return
        for field in self.query(Field):
            if field.edited or (field.has_pseudo_class("focus-within") and not field.query(Input)):
                continue
            if field.setting.path.startswith("oauth.") and data.get("oauth") is None:
                continue
            if field.children:  # a field on its way out has nothing to show in
                field.show(_get(data, field.setting.path))

    async def apply(self, field: Field) -> bool:
        """Save one field if it changed; say what is wrong in place if it cannot be."""
        path = field.setting.path
        text_box = field.setting.choices is None and not field.setting.switch
        if text_box and not field.edited:
            field.rest()  # an untouched box must not undo a change made elsewhere
            return True
        try:
            value = field.current()

            def change(profile: Profile) -> Profile | None:
                data = profile.model_dump(by_alias=True)
                *parents, leaf = path.split(".")
                target = data
                for part in parents:
                    target = target[part]
                if target[leaf] == value:
                    return None
                target[leaf] = value
                return Profile.model_validate(data)

            self.prehole.store.update(self.slug, change)
        except ValidationError as error:
            field.say(f"not saved: {plain(error)}", style.ROSE)
            return False
        except (ValueError, StoreError, OSError) as error:
            field.say(f"not saved: {error}", style.ROSE)
            return False
        field.value = value
        if text_box:
            field.shown = field.query_one(Input).value
        await self.prehole.supervisor.refresh()
        field.say("✓ saved", style.TEAL)
        self.set_timer(2.5, field.rest)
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

    async def on_descendant_blur(self, event: events.DescendantBlur) -> None:
        if isinstance(event.widget, Input) and (field := self._field_of(event.widget)):
            await self.apply(field)

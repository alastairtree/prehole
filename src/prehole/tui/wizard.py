"""The new-proxy wizard: five questions, one at a time, each a little further down the hole."""

from __future__ import annotations

import base64
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import ClassVar
from urllib.parse import urlsplit

from rich.table import Table
from rich.text import Text
from textual import events, on, work
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.timer import Timer
from textual.widget import Widget
from textual.widgets import Input, OptionList, Static, Switch
from textual.widgets.option_list import Option

from prehole import style
from prehole.auth.discovery import ProbeResult, probe
from prehole.net import is_loopback
from prehole.profile import Backend, Headers, OAuth, Profile
from prehole.recipes import RECIPES, Recipe, suggest
from prehole.secrets import Secrets
from prehole.store import StoreError, missing_secrets
from prehole.tui.base import DepthScreen, Keys
from prehole.tui.dialogs import AskSecrets, ImportProfile
from prehole.tui.hole import Hole
from prehole.tui.traffic import clean
from prehole.tui.tunnel import PasteInput, Reach, far, line, socks, through
from prehole.tunnel import TunnelState, TunnelStatus
from prehole.tunnel.command import parse_where

PROBE_DELAY = 0.5
WIDE = 110  # columns: the hole (42) and the questions (68) side by side
IMPORT = "import"
GAP = "    "
STEPS = ("what", "where", "key", "leash", "open")
# the hole widens and the words change as you get further down
DEPTHS = (
    (24, 12, "breaking ground"),
    (27, 13, "a little way down"),
    (30, 15, "past the topsoil"),
    (33, 16, "in the clay"),
    (36, 18, "nearly through"),
)
LEASHES = (
    ("let everything through", "every request goes on; you watch them all"),
    ("read-only", "looking is fine; anything that writes is refused"),
    ("I'll write rules", "start open, then say which calls to allow or refuse"),
)
_URL = re.compile(
    r"https?://\S+"
    r"|(localhost|([\w-]+\.)+[\w-]+)(:\d+)?(/\S*)?"
    r"|localhost:\d+\S*",
    re.IGNORECASE,
)


def looks_like_url(text: str) -> bool:
    return bool(_URL.fullmatch(text.strip()))


def full_url(text: str) -> str:
    """Add the scheme people leave out: http on this machine, https everywhere else."""
    text = text.strip()
    if not text or "://" in text:
        return text
    host = urlsplit(f"//{text}").hostname or ""
    return f"{'http' if is_loopback(host) else 'https'}://{text}"


def found_line(result: ProbeResult) -> Text:
    """What knocking on the backend's door told us, in one line."""
    if not result.reachable:
        return Text.assemble((f"{style.FAILED} ", style.ROSE), "nothing answers there (yet)")
    if result.auth == "oidc":
        realm = re.search(r"/realms/([^/]+)", result.issuer)
        what = result.provider or urlsplit(result.issuer).hostname or "OpenID Connect"
        if realm:
            what += f', realm "{realm[1]}"'
        said = f"found single sign-on: {what}"
    elif result.auth == "none":
        said = "answers without asking for credentials"
    else:
        summary = result.summary.removesuffix(" (untrusted TLS certificate)")
        said = summary[:1].lower() + summary[1:]
    return Text.assemble(("✓ ", style.TEAL), clean(said))


@dataclass(frozen=True)
class Field:
    """One thing step 3 asks for."""

    name: str
    label: str
    default: str = ""
    secret: bool = False
    optional: bool = False


class Choice(Widget, can_focus=True):
    """A row of options of which one is picked, with the arrows."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("left", "move(-1)", "previous"),
        Binding("right,space", "move(1)", "next"),
        Binding("enter", "submit", "open it"),
    ]
    KEYS: ClassVar[Keys] = [("enter", "open it"), ("left", "←"), ("right", "→"), ("escape", "back")]

    class Submitted(Message):
        pass

    class Changed(Message):
        pass

    def __init__(self, options: dict[str, str], *, id: str) -> None:
        super().__init__(id=id)
        self.options = options
        self.value = next(iter(options))

    def pick(self, value: str) -> None:
        self.value = value
        self.refresh()
        self.post_message(self.Changed())

    def action_move(self, by: int) -> None:
        keys = list(self.options)
        self.pick(keys[(keys.index(self.value) + by) % len(keys)])

    def action_submit(self) -> None:
        self.post_message(self.Submitted())

    def render(self) -> Text:
        out = Text(no_wrap=True, overflow="ellipsis")
        for key, label in self.options.items():
            chosen = key == self.value
            out.append("● " if chosen else "○ ", style.AMBER if chosen else style.MUTED)
            out.append(label, style.TEXT if chosen else style.MUTED)
            out.append(GAP)
        return out

    def on_click(self, event: events.Click) -> None:
        offset = event.get_content_offset(self)
        end = 0
        for key, label in self.options.items():
            end += len(f"● {label}{GAP}")
            if offset is not None and offset.x < end:
                self.pick(key)
                return


CSS = f"""
Wizard #stage {{ align: center middle; }}
Wizard #shaft {{ width: 42; height: 21; }}
Wizard #pit {{ height: 19; align: center middle; }}
Wizard #depth {{ height: 1; text-align: center; color: {style.MUTED}; margin-top: 1; }}
Wizard #column {{ width: 68; max-width: 100%; height: 21; padding: 0 1; }}
Wizard #trail {{ height: 1; margin-bottom: 2; }}
Wizard #question {{ height: 1; text-style: bold; color: {style.TEXT}; padding: 0 1; }}
Wizard #aside {{ height: 1; color: {style.MUTED}; margin-bottom: 1; padding: 0 1; }}
Wizard .step {{ height: auto; }}
Wizard #help {{ height: auto; color: {style.MUTED}; margin-top: 1; padding: 0 1; }}
Wizard Input, Wizard Choice, Wizard OptionList {{
    border: round {style.RIM}; background: {style.BG}; padding: 0 1;
    border-title-color: {style.MUTED};
}}
Wizard Input {{ height: 3; }}
Wizard Choice {{ height: 3; }}
Wizard Input:focus, Wizard Choice:focus {{
    border: round {style.AMBER}; border-title-color: {style.AMBER}; background-tint: transparent;
}}
Wizard OptionList {{ height: auto; max-height: 13; scrollbar-size-vertical: 1; }}
Wizard OptionList:focus {{ border: round {style.AMBER}; background-tint: transparent; }}
Wizard OptionList > .option-list--option-highlighted {{
    background: {style.RIM}; color: {style.TEXT}; text-style: none;
}}
Wizard OptionList > .option-list--separator {{ color: {style.RIM}; }}
Wizard #probe {{ height: auto; min-height: 1; margin-top: 1; padding: 0 1; }}
Wizard Input#via.offered {{ border: round {style.GOLD}; border-title-color: {style.GOLD}; }}
Wizard #trust-row {{ height: 1; margin-top: 1; padding: 0 1; }}
Wizard #trust-row Static {{ width: 1fr; }}
Wizard Switch {{ border: none; height: 1; padding: 0; margin-right: 2; background: {style.RIM}; }}
Wizard Switch:focus {{ background: {style.AMBER} 40%; }}
Wizard #name-row {{ height: 3; }}
Wizard #name {{ width: 1fr; }}
Wizard #port {{ width: 18; margin-left: 1; }}
Wizard.-narrow #shaft {{ display: none; }}
Wizard.-narrow #column {{ margin-top: 1; height: 21; }}
Wizard.-narrow #trail {{ margin-bottom: 1; }}
Wizard.-narrow #aside, Wizard.-narrow #help {{ margin: 0; }}
"""


class Wizard(DepthScreen):
    """Ask what, where, with which key, on how short a leash, and open it."""

    DEFAULT_CSS = CSS
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "climb", "back"),
        Binding("up", "pick(-1)", "up", show=False),
        Binding("down", "pick(1)", "down", show=False),
        # where the focus is not a text field, a stray q must not throw the answers away
        Binding("q", "stay", show=False),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._warned = ""
        self.step = 0
        self.recipe: Recipe = RECIPES["custom"]
        self.url = ""
        self.result: ProbeResult | None = None
        self.answers: dict[str, str] = {}
        self.leash = 0
        self.fields: list[Field] = []
        self._probed: tuple[str, bool] | None = None
        self._probing = False
        self._bad_cert = False
        self._timer_probe: Timer | None = None
        self._auto_address = ""
        self._named_for = ""
        self._creating = False
        self.step_keys: Keys = []
        self._reach: Reach | None = None
        self._via = ""  # what the box held when it was last taken up
        self._via_bad = ""  # why that could not be
        self._stuck = False  # the tunnel did not open, the last time it was tried
        self._again = False  # enter was pressed: the next knock is a person's wish

    @property
    def reach(self) -> Reach:
        if self._reach is None:
            self._reach = Reach(self.prehole)
        return self._reach

    @property
    def crumb(self) -> str:
        return "new hole"

    # -- layout ---------------------------------------------------------------------------------

    def body(self) -> Iterable[Widget]:
        with Horizontal(id="stage"):
            with Vertical(id="shaft"):
                with Vertical(id="pit"):
                    yield Hole(motion=self.prehole.motion)
                yield Static(id="depth")
            with Vertical(id="column"):
                yield Static(id="trail")
                yield Static(id="question")
                yield Static(id="aside")
                with Vertical(id="step-0", classes="step"):
                    yield Input(
                        placeholder="type an address, or pick below",
                        id="find",
                        select_on_focus=False,
                    )
                    yield OptionList(id="recipes")
                with Vertical(id="step-1", classes="step"):
                    yield Input(id="address", select_on_focus=False)
                    yield PasteInput(
                        placeholder="this machine · or me@server, or an ssh command",
                        id="via",
                        select_on_focus=False,
                    )
                    yield Static(id="probe")
                    with Horizontal(id="trust-row"):
                        yield Switch(id="trust", animate=False)
                        yield Static("trust this certificate")
                with Vertical(id="step-2", classes="step"):
                    for i in range(3):
                        yield Input(id=f"field-{i}", select_on_focus=False)
                with Vertical(id="step-3", classes="step"):
                    yield OptionList(id="leash")
                with Vertical(id="step-4", classes="step"):
                    with Horizontal(id="name-row"):
                        yield Input(id="name", select_on_focus=False)
                        yield Input(id="port", type="integer", max_length=5, select_on_focus=False)
                    yield Choice(
                        {"basic": "basic auth", "header": "header key", "none": "nothing"},
                        id="auth",
                    )
                yield Static(id="help")

    def on_mount(self) -> None:
        self.query_one("#recipes", OptionList).can_focus = False
        self.query_one("#address", Input).border_title = "address"
        self.query_one("#via", Input).border_title = "reached from (optional)"
        self.query_one("#name", Input).border_title = "name"
        self.query_one("#port", Input).border_title = "local port"
        self.query_one("#auth").border_title = "tools sign in to it with"
        leash = self.query_one("#leash", OptionList)
        for i, (title, what) in enumerate(LEASHES):
            gap = "" if i == len(LEASHES) - 1 else "\n "
            leash.add_option(
                Option(Text.assemble((title, style.TEXT), "\n", (what, style.MUTED), gap))
            )
        leash.highlighted = 0
        self._list_recipes("")
        self._show(0)

    def on_resize(self) -> None:
        self.set_class(self.size.width < WIDE, "-narrow")
        self._paint()

    def _list_recipes(self, wanted: str) -> None:
        options = self.query_one("#recipes", OptionList)
        if looks_like_url(wanted):
            matches, chosen = list(RECIPES.values()), suggest(wanted)
        else:
            text = wanted.strip().casefold()
            matches = [r for r in RECIPES.values() if text in f"{r.title} {r.blurb}".casefold()]
            matches.sort(key=lambda r: text not in r.title.casefold())
            matches = matches or list(RECIPES.values())
            chosen = matches[0].key
            if len(text) >= 3 and "import from a friend".startswith(text):
                chosen = IMPORT
        options.clear_options()
        width = max(len(r.title) for r in RECIPES.values())
        for r in matches:
            row = Table.grid(padding=(0, 1))
            row.add_column(width=1)
            row.add_column(width=width + 1)
            row.add_column(no_wrap=True, overflow="ellipsis", ratio=1)
            row.expand = True
            blurb = Text(r.blurb.replace("`", ""), style.MUTED)
            row.add_row(Text(r.icon, style.AMBER), Text(r.title), blurb)
            options.add_option(Option(row, id=r.key))
        options.add_option(None)
        options.add_option(
            Option(
                Text.assemble(("⇣ ", style.VIOLET), " Import from a friend"),
                id=IMPORT,
            )
        )
        options.highlighted = options.get_option_index(chosen)

    # -- moving between steps -------------------------------------------------------------------

    def _show(self, step: int) -> None:
        down = step > self.step
        self.step = step
        for i in range(len(STEPS)):
            self.query_one(f"#step-{i}").display = i == step
        width, height, words = DEPTHS[step]
        hole = self.query_one(Hole)
        hole.styles.width, hole.styles.height = width, height
        if down:
            hole.drop(style.AMBER)
        self.query_one("#depth", Static).update(f"▽ {words}")
        (self._enter_what, self._enter_where, self._enter_key, self._enter_leash, self._enter_open)[
            step
        ]()
        self._paint()

    def _paint(self) -> None:
        """The trail, the question and the line of help, which follow what is known."""
        trail = Text()
        for i, name in enumerate(STEPS):
            skipped = i == 2 and self.step > 2 and self._kind() is None
            if i:
                trail.append(" ─ " if i <= self.step else " ╌ ", style.RIM)
            if i == self.step:
                trail.append(f"◉ {name}", f"bold {style.AMBER}")
            elif skipped:
                trail.append(f"· {name}", style.RIM)
            elif i < self.step:
                trail.append(f"● {name}", style.MUTED)
            else:
                trail.append(f"○ {name}", style.MUTED)
        self.query_one("#trail", Static).update(Text.assemble(" ", trail))
        question, aside, help_text = self._words()
        self.query_one("#question", Static).update(question)
        aside_line = Text(clean(aside), overflow="ellipsis", no_wrap=True)
        self.query_one("#aside", Static).update(aside_line)
        self.query_one("#help", Static).update(help_text)
        # at 80x24 the list of step 1 needs the row more than the sentence does
        self.query_one("#aside").display = not (self.step == 0 and self.has_class("-narrow"))

    def _words(self) -> tuple[str, str, Text]:
        recipe = self.recipe
        if self.step == 0:
            typed = self.query_one("#find", Input).value
            if looks_like_url(typed):
                said = f"enter to go and look at {full_url(typed)}"
            else:
                key = self._highlighted()
                said = (
                    "Paste a share link, or give the path of a profile file."
                    if key == IMPORT
                    else RECIPES[key].setup_hint.replace("`", "")
                )
            return "What are you digging to?", "An API you want your tools to reach.", Text(said)
        if self.step == 1:
            hint = "The backend's address. Its paths stay as they are."
            if recipe.url:
                hint = f"{recipe.title} is always here; change it for a gateway of your own."
            elif recipe.key == "prefect":
                hint = "The address you open the Prefect UI at."
            if self._bad_cert and not self.trusted:
                hint = (
                    "Someone could be in between. If you are sure of this server, space trusts it. "
                    "Or tab back to the address, and enter goes on without."
                )
            elif self.result and not self.result.reachable and not self.reach.settings:
                hint = "Only another machine can reach it? tab, and name it: me@server."
            elif self._stuck:
                hint = "Put that right, then enter in “reached from” tries again."
            elif self.reach.settings:
                via = self.reach.settings.via
                if socks(via):
                    hint = f"Requests go {through(via)}."
                else:
                    hint = f"Requests leave from {clean(far(via))}: localhost means that machine."
            return "Where is it?", recipe.title, Text(hint)
        if self.step == 2:
            return self._key_words()
        if self.step == 3:
            return (
                "How short a leash?",
                "What tools may do through this hole.",
                Text("You can change this at any time."),
            )
        said = "enter opens it"
        if self._kind() == "oauth":
            said += ", then your browser signs you in"
        mode = self.query_one("#auth", Choice).value
        if mode == "none":
            said += ". Anything on this machine could then use it"
        elif self._default_mode() == "header" != mode:
            said = f"{self.recipe.title}'s own tools need the header key"
        leash = LEASHES[self.leash][0] if self.leash != 2 else "rules to come"
        where = self.url
        if self.reach.settings:
            via = self.reach.settings.via
            where += f"  {through(via)}" if socks(via) else f"  via {far(via)}"
        return "Ready to open it?", f"{where}  ·  {leash}", Text(f"{said}.")

    def _default_mode(self) -> str:
        """How tools sign in to this hole unless someone says otherwise."""
        return self.recipe.build(self.url).local_auth.mode

    def _key_words(self) -> tuple[str, str, Text]:
        kind, recipe = self._kind(), self.recipe
        if kind == "waiting":
            return (
                "Who are you, down there?",
                self.url,
                Text("Still listening at the door. enter goes on without waiting."),
            )
        if kind == "oauth":
            found = ""
            if self.result and self.result.auth == "oidc":
                found = found_line(self.result).plain.removeprefix("✓ ")
            client = clean(self.answers.get("client_id") or "prehole")
            redirect = OAuth(issuer="https://x").redirect_uri
            said = Text.assemble(
                f'Your identity provider needs a public client, id "{client}".\nRedirect address: ',
                (redirect, style.AMBER),
            )
            return "How do you sign in?", found or self.url, said
        if kind == "basic":
            return "Who are you?", "It asks for a username and password.", self._kept()
        if kind == "api-key":
            return "What is the key?", "And which header it goes in.", self._kept()
        said = Text(recipe.setup_hint.replace("`", ""))
        if recipe.secret_prompts and recipe.secret_prompts[0].help_url:
            said.append(f"\n{recipe.secret_prompts[0].help_url}", style.AMBER)
        return "What is the key?", self._kept().plain, said

    def _kept(self) -> Text:
        return Text("Kept on this machine, and never handed to your tools.")

    def _highlighted(self) -> str:
        options = self.query_one("#recipes", OptionList)
        if options.highlighted is None:
            return "custom"
        return options.get_option_at_index(options.highlighted).id or "custom"

    def _keys(self, *keys: tuple[str, str]) -> None:
        self.step_keys = list(keys)
        self.refresh_keys()

    def keys_now(self) -> Keys:
        if isinstance(self.focused, Choice):
            return list(Choice.KEYS)
        return list(self.step_keys)

    def _enter_what(self) -> None:
        self._keys(("enter", "choose"), ("↑↓", "pick"), ("escape", "leave"))
        self.query_one("#find", Input).focus()

    def _enter_where(self) -> None:
        address = self.query_one("#address", Input)
        address.placeholder = self.recipe.url_hint
        self.query_one("#trust-row").display = self._bad_cert
        self._keys(("enter", "next"), ("tab", "from elsewhere?"), ("escape", "back"))
        address.focus()

    def _enter_key(self) -> None:
        self.fields = self._fields()
        for i in range(3):
            box = self.query_one(f"#field-{i}", Input)
            box.display = i < len(self.fields)
            if i < len(self.fields):
                field = self.fields[i]
                box.border_title = field.label
                box.password = field.secret
                box.placeholder = "empty for a public client" if field.optional else ""
                box.value = self.answers.get(field.name, field.default)
        self._keys(("enter", "next"), *([("tab", "next field")] if len(self.fields) > 1 else []),
                   ("escape", "back"))  # fmt: skip
        if self.fields:
            self._missing_field().focus()
        else:
            self.set_focus(None)

    def _enter_leash(self) -> None:
        self._keys(("enter", "choose"), ("↑↓", "pick"), ("escape", "back"))
        leash = self.query_one("#leash", OptionList)
        leash.highlighted = self.leash
        leash.focus()

    def _enter_open(self) -> None:
        name, port = self.query_one("#name", Input), self.query_one("#port", Input)
        if self._named_for != f"{self.recipe.key} {self.url}":
            self._named_for = f"{self.recipe.key} {self.url}"
            fixed = self.recipe.url and self.url == self.recipe.url
            host = urlsplit(self.url).hostname or "backend"
            via = self.reach.settings.via if self.reach.settings else ""
            if via and not socks(via) and is_loopback(host):  # "localhost" says nothing
                host = far(via)
            name.value = self.recipe.title if fixed else host
            self.query_one("#auth", Choice).pick(self._default_mode())
        if not port.value:
            port.value = str(self.prehole.store.free_port())
        self._keys(("enter", "open it"), ("tab", "next field"), ("escape", "back"))
        name.focus()

    def save_pending(self) -> str | None:
        """Nothing here is kept until it is opened, so say so once something was filled in."""
        address = self.query_one("#address", Input).value.strip()
        typed = (
            looks_like_url(self.query_one("#find", Input).value)
            or (address and address != self._auto_address)
            or self.answers
            or self.step >= 3  # the leash, the name and the port have been chosen
        )
        if self.step == 2:
            boxes = [self.query_one(f"#field-{i}", Input) for i in range(len(self.fields))]
            pairs = zip(boxes, self.fields, strict=True)
            typed = typed or any(box.value.strip() not in ("", f.default) for box, f in pairs)
        return "What you filled in for the new hole is not kept." if typed else None

    def action_climb(self) -> None:
        if self.step == 0:
            find = self.query_one("#find", Input)
            if find.value:
                find.value = ""
            else:
                super().action_climb()
            return
        back = self.step - 1
        if back == 2 and self._kind() is None:
            back = 1
        self._keep_answers()
        self._show(back)

    def action_stay(self) -> None:
        """Keep the answers."""

    def action_pick(self, by: int) -> None:
        if self.step == 0:
            options = self.query_one("#recipes", OptionList)
            (options.action_cursor_down if by > 0 else options.action_cursor_up)()

    # -- step 1: what ---------------------------------------------------------------------------

    @on(Input.Changed, "#find")
    def _finding(self, event: Input.Changed) -> None:
        self._list_recipes(event.value)
        self._paint()

    @on(OptionList.OptionHighlighted, "#recipes")
    def _browsing(self) -> None:
        if self.step == 0:
            self._paint()

    @on(Input.Submitted, "#find")
    def _typed(self, event: Input.Submitted) -> None:
        key = self._highlighted()
        typed = event.value.strip()
        if key == IMPORT:
            self._import()
            return
        self._choose(RECIPES[key], typed if looks_like_url(typed) else "")

    @on(OptionList.OptionSelected, "#recipes")
    def _clicked(self, event: OptionList.OptionSelected) -> None:
        if event.option.id == IMPORT:
            self._import()
        elif event.option.id:
            typed = self.query_one("#find", Input).value.strip()
            self._choose(RECIPES[event.option.id], typed if looks_like_url(typed) else "")

    def _choose(self, recipe: Recipe, url: str) -> None:
        address = self.query_one("#address", Input)
        if recipe.key != self.recipe.key:
            self.answers.clear()
        self.recipe = recipe
        if url:
            address.value = full_url(url)
        elif recipe.url:
            address.value = self._auto_address = recipe.url
        elif address.value == self._auto_address:
            address.value = ""
        self._show(1)
        if address.value:
            self._start_probe()

    def _import(self) -> None:
        self.app.push_screen(ImportProfile(), self._imported)

    def _imported(self, slug: str | None) -> None:
        if slug is None:
            return
        app = self.prehole
        profile = app.store.load(slug)
        missing = missing_secrets(profile, app.store.secrets(slug))
        app.pop_screen()
        app.dig(slug, "connect")
        sign_in = profile.oauth is not None and profile.oauth.flow == "browser"
        if missing:

            def answered(saved: bool | None) -> None:
                if sign_in and saved is not None:  # None: the dialog was taken away
                    app.sign_in(slug)

            app.push_screen(AskSecrets(slug, missing), answered)
        elif sign_in:
            app.sign_in(slug)

    # -- step 2: where --------------------------------------------------------------------------

    @property
    def trusted(self) -> bool:
        return self.query_one("#trust", Switch).value

    @on(Input.Changed, "#address")
    def _address_changed(self, event: Input.Changed) -> None:
        if self._timer_probe:
            self._timer_probe.stop()
        url = full_url(event.value)
        if self._probed and self._probed[0] != url:
            self._forget_probe()
        if looks_like_url(event.value):
            self._timer_probe = self.set_timer(PROBE_DELAY, self._start_probe)

    def _forget_probe(self) -> None:
        self.workers.cancel_group(self, "probe")
        self._probed, self.result, self._probing, self._bad_cert = None, None, False, False
        self._stuck = False
        self.query_one("#trust", Switch).value = False
        self.query_one("#trust-row").display = False
        self.query_one("#probe", Static).update("")
        self.query_one("#via").remove_class("offered")

    # where it is reached from: taken up on enter or on leaving the box, never while typing,
    # which would knock on half-typed machines

    async def _take_via(self) -> bool:
        """Make the box's text the way out; False, with the reason shown, if it is not one."""
        text = self.query_one("#via", Input).value.strip()
        if text != self._via:
            self._via, self._via_bad = text, ""
            try:
                settings = parse_where(text) if text else None
            except ValueError as error:
                settings, self._via_bad = None, str(error)
            self._forget_probe()
            await self.reach.use(settings)
        if self._via_bad:
            self.query_one("#probe", Static).update(
                Text.assemble((f"{style.FAILED} ", style.ROSE), clean(self._via_bad))
            )
        return not self._via_bad

    @on(Input.Submitted, "#via")
    async def _via_given(self) -> None:
        if not await self._take_via():
            return
        url = self._address()
        if not url:
            self.query_one("#address", Input).focus()
        elif self._probed and self.result and self.result.reachable:
            self.url = url
            self._show(2 if self._kind() else 3)
        else:
            self.url, self._probed = url, None  # another go, if the last one failed
            self._again = True
            self._start_probe()
        self._paint()

    @on(Input.Blurred, "#via")
    async def _via_left(self) -> None:
        if self.step == 1 and await self._take_via():
            self._start_probe()
            self._paint()

    def _progress(self, status: TunnelStatus) -> None:
        if not self.query("#probe"):
            return
        if self._probing and status.state is TunnelState.CONNECTING:
            self.query_one("#probe", Static).update(line(status))
        elif self._stuck and status.state is TunnelState.OPEN:
            self.call_later(self._knock_again)  # it got there by itself
        elif self._stuck and status.state in (TunnelState.BROKEN, TunnelState.NEEDS_YOU):
            self.query_one("#probe", Static).update(line(status, key=False))

    def _knock_again(self) -> None:
        if self._stuck:
            self._probed = None
            self._start_probe()

    async def on_unmount(self) -> None:
        if self._reach is not None:
            await self._reach.release()

    @on(Switch.Changed, "#trust")
    def _trust_changed(self) -> None:
        if self._bad_cert:
            self._start_probe()

    def _address(self) -> str:
        """The backend's address as the profile would hold it, or "" when it is not one."""
        text = full_url(self.query_one("#address", Input).value)
        if not looks_like_url(text):
            return ""
        try:
            return self.recipe.build(text).url
        except ValueError:
            return ""

    def _start_probe(self) -> None:
        url = self._address()
        if not url:
            return
        key = (full_url(self.query_one("#address", Input).value), self.trusted)
        if key == self._probed:
            return
        self._probed, self._probing, self.result = key, True, None
        self._stuck = False
        said = "◌ knocking…"
        if self.reach.settings:
            via = self.reach.settings.via
            said = f"◌ connecting {through(via)}…"
        self.query_one("#probe", Static).update(Text(clean(said), style.MUTED))
        self._knock(url, key[1])

    @work(exclusive=True, group="probe", exit_on_error=False)
    async def _knock(self, url: str, trusted: bool) -> None:
        backend = Backend(verify_tls=not trusted)
        status = None
        if self.reach.settings:
            again, self._again = self._again, False
            status = await self.reach.open(backend.connect_timeout, self._progress, again=again)
        if status and status.state is not TunnelState.OPEN:
            self.result, self._probing = None, False
            self._probed = None  # so that enter tries the tunnel again
            self._stuck = True
            self.query_one("#probe", Static).update(line(status, key=False))
            self.query_one(Hole).drop(style.ROSE, refused=True)
            self._paint()
            return
        if status:
            said = f"◌ knocking {through(status.via)}…"
            self.query_one("#probe", Static).update(Text(said, style.MUTED))
        result = await probe(url, backend, self.reach.lease)
        self.result, self._probing = result, False
        self._bad_cert = self._bad_cert or result.tls_error
        found = found_line(result)
        if result.tls_error:
            found = Text.assemble(("! ", style.GOLD), "its certificate is not trusted here")
        elif status and result.reachable:
            found.append(f" · {through(status.via)}", style.MUTED)
        elif status:  # the far end's own words, not "nothing answers"
            problem = result.detail.partition(": ")[2] or result.detail
            found = Text.assemble((f"{style.FAILED} ", style.ROSE), clean(problem))
        self.query_one("#probe", Static).update(found)
        via = self.query_one("#via")
        via.set_class(not result.reachable and not self.reach.settings, "offered")
        self.query_one("#trust-row").display = self._bad_cert
        if trusted and self.query_one("#trust", Switch).has_focus:
            self.query_one("#address", Input).focus()  # so that enter goes on
        hole = self.query_one(Hole)
        hole.drop(style.TEAL if result.reachable else style.ROSE, refused=not result.reachable)
        if self.step == 2:
            # it was still knocking when the person went on
            self._keep_answers()
            self._show(3 if self._kind() is None else 2)
        elif self.step:
            self._paint()

    @on(Input.Submitted, "#address")
    async def _addressed(self) -> None:
        if not await self._take_via():
            self.query_one("#via", Input).focus()
            return
        url = self._address()
        if not url:
            self.query_one("#probe", Static).update(
                Text.assemble((f"{style.FAILED} ", style.ROSE), "that is not an address")
            )
            return
        if url != self.url:
            self.url = url
        self._again = self._stuck
        self._start_probe()
        if self._bad_cert and not self.trusted and url != self._warned:
            self._warned = url  # once: going on without it is a choice too
            self.query_one("#trust", Switch).focus()
            self._paint()
            return
        self._show(2 if self._kind() else 3)

    # -- step 3: the key ------------------------------------------------------------------------

    def _kind(self) -> str | None:
        """What step 3 has to ask for; None when there is nothing to ask."""
        recipe = self.recipe
        if recipe.key in ("api-key", "bearer"):
            return recipe.key
        if recipe.secret_prompts:
            return "prompts"
        auth = self.result.auth if self.result else None
        if recipe.needs_oauth:
            if recipe.key == "prefect" and auth in ("none", "basic"):
                return None if auth == "none" else "basic"
            return "oauth"
        if self._probing:
            return "waiting"
        return {"oidc": "oauth", "bearer": "bearer", "basic": "basic"}.get(auth or "")

    def _fields(self) -> list[Field]:
        match self._kind():
            case "api-key":
                return [
                    Field("header", "header name", "X-API-Key"),
                    Field("api_key", "API key", secret=True),
                ]
            case "bearer":
                return [Field("token", "token", secret=True)]
            case "prompts":
                return [Field(p.name, p.label, secret=True) for p in self.recipe.secret_prompts]
            case "basic":
                return [Field("user", "username"), Field("password", "password", secret=True)]
            case "oauth":
                issuer = self.result.issuer if self.result else ""
                return [
                    Field("issuer", "issuer address", issuer),
                    Field("client_id", "client id", "prehole"),
                    Field("client_secret", "client secret", secret=True, optional=True),
                ]
        return []

    def _keep_answers(self) -> None:
        if self.step != 2:
            return
        for i, field in enumerate(self.fields):
            value = self.query_one(f"#field-{i}", Input).value.strip()
            if value and value != field.default:
                self.answers[field.name] = value
            else:
                self.answers.pop(field.name, None)

    def _answer(self, field: Field) -> str:
        return self.answers.get(field.name, field.default)

    def _missing_field(self) -> Input:
        """The first field still to be filled in, or else the first."""
        for i, field in enumerate(self.fields):
            box = self.query_one(f"#field-{i}", Input)
            if not box.value.strip() and not field.optional:
                return box
        return self.query_one("#field-0", Input)

    @on(Input.Submitted, "#field-0,#field-1,#field-2")
    def _filled(self) -> None:
        self._keep_answers()
        missing = [f for f in self.fields if not f.optional and not self._answer(f)]
        if missing:
            self._missing_field().focus()
            self.query_one("#help", Static).update(
                Text(f"It needs the {missing[0].label} to go on.", style.GOLD)
            )
            return
        problem = self._problem()
        if problem:
            self.query_one("#help", Static).update(Text(problem, style.GOLD))
            return
        self._show(3)

    def _problem(self) -> str:
        try:
            if self._kind() == "oauth":
                self._oauth()
            elif self._kind() == "api-key":
                Headers(set={self.answers.get("header", "X-API-Key"): "x"})
        except ValueError:
            if self._kind() == "oauth":
                return "The issuer is an address, like https://login.example.com/realms/name."
            return "A header name is one word, like X-API-Key."
        return ""

    def key_enter(self) -> None:
        if self.step == 2 and not self.fields:
            self._show(3)

    def _oauth(self) -> OAuth:
        by_name = {f.name: self._answer(f) for f in self._fields()}
        issuer = full_url(by_name["issuer"])
        return OAuth(issuer=issuer, client_id=by_name["client_id"])

    # -- step 4: leash --------------------------------------------------------------------------

    @on(OptionList.OptionSelected, "#leash")
    def _leashed(self, event: OptionList.OptionSelected) -> None:
        self.leash = event.option_index
        self._show(4)

    # -- step 5: open ---------------------------------------------------------------------------

    @on(Choice.Changed)
    def _auth_changed(self) -> None:
        if self.step == 4:
            self._paint()

    @on(Choice.Submitted)
    @on(Input.Submitted, "#name,#port")
    async def _open(self) -> None:
        if self._creating:
            return
        unanswered = any(not f.optional and not self._answer(f) for f in self._fields())
        if unanswered or self._problem():
            self._show(2)  # the backend turned out to want something after they had gone past
            return
        try:
            profile, secrets = self._profile()
        except ValueError as error:
            self.query_one("#help", Static).update(Text(clean(str(error)), style.GOLD))
            return
        self._creating = True
        app = self.prehole
        try:
            slug = app.store.create(profile, secrets, assign_port=False)
        except (StoreError, OSError) as error:
            self.query_one("#help", Static).update(Text(clean(str(error)), style.ROSE))
            self._creating = False
            return
        await app.supervisor.refresh()
        await self.reach.release()  # the proxy has its own hold on the tunnel now
        tab = "rules" if self.leash == 2 else "connect"
        app.pop_screen()
        app.dig(slug, tab)
        if profile.oauth:
            app.sign_in(slug)

    def _profile(self) -> tuple[Profile, Secrets]:
        """The profile and secrets the answers add up to."""
        name = self.query_one("#name", Input).value.strip()
        if not name:
            raise ValueError("It needs a name.")
        port_text = self.query_one("#port", Input).value.strip()
        port = int(port_text) if port_text.isdigit() else -1
        if not 0 <= port <= 65535:
            raise ValueError("A port is a number up to 65535 (0 picks a new one each time).")
        taken = [p.name for p in self.prehole.store.load_all()[0].values() if p.listen.port == port]
        if port and taken:
            raise ValueError(f"Port {port} belongs to {taken[0]}. Pick another.")

        kind = self._kind()
        answers = {f.name: self._answer(f) for f in self._fields()}
        secrets = Secrets.generate()
        header = answers.get("header", "")
        profile = self.recipe.build(
            self.url, oauth=self._oauth() if kind == "oauth" else None, header=header
        )
        if kind == "oauth":
            secrets.client_secret = answers["client_secret"]
            if self.recipe.key == "custom":
                profile.recipe = "oidc"
        elif kind == "basic":
            pair = f"{answers['user']}:{answers['password']}".encode()
            secrets.values = {"basic": base64.b64encode(pair).decode()}
            profile.headers = Headers(set={"Authorization": "Basic {secret:basic}"})
        elif kind == "bearer":
            secrets.values = {"token": answers["token"]}
            profile.headers = Headers(set={"Authorization": "Bearer {secret:token}"})
        elif kind in ("api-key", "prompts"):
            secrets.values = {k: v for k, v in answers.items() if k != "header"}

        profile.name = name
        profile.listen = profile.listen.model_copy(update={"port": port})
        mode = self.query_one("#auth", Choice).value
        profile.local_auth = profile.local_auth.model_copy(update={"mode": mode})
        profile.policy = profile.policy.model_copy(update={"read_only": self.leash == 1})
        if self.trusted and self._bad_cert:
            profile.backend = profile.backend.model_copy(update={"verify_tls": False})
        if self.reach.settings:
            profile.tunnel = self.reach.settings
            secrets.values = {**secrets.values, **self.reach.secrets}
        return profile, secrets

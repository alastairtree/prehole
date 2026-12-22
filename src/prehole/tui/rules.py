"""What may go through: read-only, the allow and deny lists, and a line to try them on."""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar, cast

from pydantic import ValidationError
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.widget import Widget
from textual.widgets import Input, Static, TextArea

from prehole import style
from prehole.engine.policy import METHODS, BadPath, PolicyEngine, Rule
from prehole.profile import Policy
from prehole.store import StoreError
from prehole.tui.toggle import Toggle
from prehole.tui.traffic import clean

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp
    from prehole.tui.base import Keys

LISTS = (
    ("deny", "refuse", "e.g. DELETE /x/**"),
    ("allow", "allow only", "empty: all goes"),
    ("read_only_allow", "read-only lets by", "e.g. POST /x/filter"),
)


def rules_in(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


def problem_in(rules: list[str]) -> str:
    """Why these rules cannot be used, or nothing."""
    for rule in rules:
        try:
            Rule.parse(rule)
        except ValueError as error:
            return str(error)
    return ""


def verdict(policy: Policy, line: str) -> Text:
    """What would happen to "METHOD /path" under this policy."""
    words = line.split()
    if not words:
        return Text("type a request to see what would happen to it", style.MUTED)
    method = words[0].upper() if words[0].upper() in METHODS else "GET"
    rest = words[1:] if words[0].upper() in METHODS else words
    if not rest:
        return Text("…and a path", style.MUTED)
    path = rest[0].partition("?")[0]
    if not path.startswith("/"):
        path = "/" + path
    try:
        decision = PolicyEngine(policy).decide(method, path, {})
    except BadPath as error:
        return Text(f"✕ refused: {error}", style.ROSE)
    what = Text(f"{method} {clean(path)}", style.TEXT)
    if decision.allowed:
        out = Text.assemble(("✓ goes through   ", f"bold {style.TEAL}"), what)
        if decision.rule:
            out.append(f"   by {clean(decision.rule)}", style.MUTED)
        return out
    out = Text.assemble(("⊘ refused   ", f"bold {style.ROSE}"), what)
    why = decision.reason
    if decision.rule and decision.rule != "read_only":
        why = f"denied by {decision.rule}"
    return out.append(f"   {clean(why)}", style.MUTED)


class RulesTab(Vertical):
    """Edits are saved as you leave a box; a rule that cannot work is said in place."""

    DEFAULT_CSS = f"""
    RulesTab {{ padding: 0 1; height: 1fr; }}
    RulesTab #read-only-row {{ height: 1; margin-bottom: 1; }}
    RulesTab #try {{ margin-top: 1; }}
    Dig.short RulesTab #try {{ margin-top: 0; }}
    Dig.short RulesTab #verdict {{ margin: 0; }}
    RulesTab #read-only-words {{ width: 1fr; height: 1; padding-left: 1; }}
    RulesTab #lists {{ height: 1fr; min-height: 4; }}
    RulesTab TextArea {{
        width: 1fr; height: 1fr; border: round {style.RIM}; padding: 0 1; margin-right: 1;
        background: {style.BG}; border-title-color: {style.MUTED};
        border-subtitle-color: {style.MUTED};
    }}
    RulesTab TextArea:focus {{
        border: round {style.AMBER}; background-tint: 0%; border-title-color: {style.TEXT};
    }}
    RulesTab TextArea.-bad {{ border: round {style.ROSE} !important; }}
    RulesTab TextArea .text-area--cursor-line {{ background: {style.BG}; }}
    RulesTab TextArea:focus .text-area--cursor-line {{ background: {style.PANEL}; }}
    RulesTab #try {{
        height: 3; border: round {style.RIM}; padding: 0 1; background: {style.BG};
        border-title-color: {style.MUTED};
    }}
    RulesTab #try:focus {{ border: round {style.AMBER}; }}
    RulesTab #verdict {{ height: 1; padding: 0 1; margin-bottom: 1; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("ctrl+s", "save", "save the rules"),
        Binding("t", "try_it", "try a request"),
    ]
    KEYS: ClassVar[Keys] = [
        ("space", "read-only"),
        ("tab", "lists"),
        ("t", "try it"),
        ("1", "traffic"),
        ("escape", "up"),
    ]
    EDIT_KEYS: ClassVar[Keys] = [
        ("tab", "save, next"),
        ("ctrl+s", "save"),
        ("escape", "save, leave"),
    ]
    TRY_KEYS: ClassVar[Keys] = [("escape", "leave the field")]

    def __init__(self, slug: str) -> None:
        super().__init__()
        self.slug = slug
        self._loaded: dict[str, list[str]] = {}

    @property
    def prehole(self) -> PreholeApp:
        return cast("PreholeApp", self.app)

    def primary(self) -> Widget:
        return next(iter(self.query(Toggle)), self)

    def compose(self) -> ComposeResult:
        with Horizontal(id="read-only-row"):
            yield Toggle(id="read-only")
            yield Static(id="read-only-words")
        with Horizontal(id="lists"):
            for name, title, hint in LISTS:
                box = TextArea(id=name, soft_wrap=False, tab_behavior="focus")
                box.border_title = f" {title} "
                box.border_subtitle = f" {hint} "
                box.__dict__["KEYS"] = self.EDIT_KEYS
                yield box
        line = Input(placeholder="DELETE /api/things/42", id="try")
        line.border_title = " try it "
        line.__dict__["KEYS"] = self.TRY_KEYS
        yield line
        yield Static(id="verdict")

    def on_mount(self) -> None:
        self.refresh_view()

    def refresh_view(self) -> None:
        """Take up the saved rules, without overwriting a box being edited."""
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy is None or not (self.query(Toggle) and self.query("#verdict")):
            return  # not built yet, or being taken down
        policy = proxy.profile.policy
        self.query_one(Toggle).set(policy.read_only)
        for name, _, _ in LISTS:
            saved = list(getattr(policy, name))
            if self._loaded.get(name) != saved:
                self._loaded[name] = saved
                self.query_one(f"#{name}", TextArea).text = "\n".join(saved)
        self._describe(policy.read_only)
        self._try()

    def _describe(self, read_only: bool) -> None:
        words = Text()
        words.append("read-only", f"bold {style.TEAL if read_only else style.TEXT}")
        words.append(
            "   only GET, HEAD and OPTIONS go through"
            if read_only
            else "   off: writes reach the backend",
            style.MUTED,
        )
        self.query_one("#read-only-words", Static).update(words)

    def _draft(self) -> Policy:
        """The policy as the screen has it, leaving out rules that cannot be read."""
        lists = {}
        for name, _, _ in LISTS:
            lines = rules_in(self.query_one(f"#{name}", TextArea).text)
            lists[name] = [line for line in lines if not problem_in([line])]
        return Policy(read_only=self.query_one(Toggle).value, **lists)

    def _try(self) -> None:
        line = self.query_one("#try", Input).value
        self.query_one("#verdict", Static).update(verdict(self._draft(), line))

    async def save(self) -> None:
        """Save what can be saved; a box with a bad rule is marked and kept as it is."""
        changes: dict[str, object] = {"read_only": self.query_one(Toggle).value}
        for name, title, hint in LISTS:
            box = self.query_one(f"#{name}", TextArea)
            rules = rules_in(box.text)
            problem = problem_in(rules)
            box.set_class(bool(problem), "-bad")
            box.border_subtitle = Content(f" {clean(problem) if problem else hint} ")
            box.styles.border_subtitle_color = style.ROSE if problem else style.MUTED
            box.border_title = f" {title} "
            if not problem:
                changes[name] = rules
        store = self.prehole.store
        try:
            profile = store.load(self.slug)
            if all(getattr(profile.policy, k) == v for k, v in changes.items()):
                return
            for key, value in changes.items():
                setattr(profile.policy, key, value)
                if key != "read_only":
                    self._loaded[key] = list(cast("list[str]", value))
            store.save(self.slug, profile)
        except (StoreError, ValidationError, OSError) as error:
            self.notify(clean(str(error)), markup=False, severity="error")
            return
        await self.prehole.supervisor.refresh()
        self.notify("rules saved", timeout=2)

    async def on_toggle_changed(self, event: Toggle.Changed) -> None:
        self._describe(event.value)
        self._try()
        await self.save()
        if event.value:
            self.prehole.found("read-only")

    def on_text_area_changed(self) -> None:
        self._try()

    def on_input_changed(self, event: Input.Changed) -> None:
        self._try()
        if len(event.value.split()) > 1:
            self.prehole.found("try-rule")

    async def on_descendant_blur(self, event: events.DescendantBlur) -> None:
        # leaving the screen blurs a box too, when there is nothing left to read
        if isinstance(event.widget, TextArea) and self.query(Toggle):
            await self.save()

    async def action_save(self) -> None:
        await self.save()

    def action_try_it(self) -> None:
        self.query_one("#try", Input).focus()

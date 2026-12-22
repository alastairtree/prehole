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
from prehole.profile import Policy, Profile
from prehole.recipes import RECIPES, missing_reads
from prehole.store import StoreError
from prehole.tui.stops import ARROWS, Lines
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


def problem_in(rules: list[str], *, graphql: bool = False) -> str:
    """Why these rules cannot be used, or nothing."""
    for rule in rules:
        try:
            Rule.parse(rule, graphql=graphql)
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
    if decision.graphql and "?" not in rest[0]:
        head = Text.assemble(("? depends   ", f"bold {style.GOLD}"), what)
        return head.append("   only if it is a GraphQL query", style.MUTED)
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


class RulesTab(Vertical, can_focus=True):
    """Edits are saved as you leave a box; a rule that cannot work is said in place."""

    DEFAULT_CSS = f"""
    RulesTab {{ padding: 0 1; height: 1fr; }}
    RulesTab:focus {{ background-tint: 0%; }}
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
    RulesTab #missing {{ height: auto; padding: 0 1; margin-bottom: 1; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("ctrl+s", "save", "save the rules"),
        Binding("r", "read_only", "read-only on or off"),
        Binding("t", "try_it", "try a request"),
        Binding("enter", "screen.step(1)", "into the page", show=False),
        *ARROWS,
        Binding("plus", "add_missing", "add what the recipe lets by"),
    ]
    KEYS: ClassVar[Keys] = [
        ("←→", "tabs"),
        ("↑↓", "lists"),
        ("r", "read-only"),
        ("t", "try it"),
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
        self._loaded: dict[str, list[str]] = {}  # what each box was filled from
        self._saved: dict[str, list[str]] = {}  # what the profile last said

    @property
    def prehole(self) -> PreholeApp:
        return cast("PreholeApp", self.app)

    def primary(self) -> Widget:
        return self

    def compose(self) -> ComposeResult:
        with Horizontal(id="read-only-row"):
            yield Toggle(id="read-only")
            yield Static(id="read-only-words")
        with Horizontal(id="lists"):
            for name, title, hint in LISTS:
                box = Lines(id=name, soft_wrap=False, tab_behavior="focus")
                box.border_title = f" {title} "
                box.border_subtitle = f" {hint} "
                box.__dict__["KEYS"] = self.EDIT_KEYS
                yield box
        line = Input(placeholder="DELETE /api/things/42", id="try")
        line.border_title = " try it "
        line.__dict__["KEYS"] = self.TRY_KEYS
        yield line
        yield Static(id="verdict")
        yield Static(id="missing")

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
            box = self.query_one(f"#{name}", TextArea)
            first = name not in self._loaded
            if first or (saved != self._loaded[name] and not (box.has_focus or self._dirty(name))):
                self._loaded[name] = saved
                box.text = "\n".join(saved)
            elif saved == rules_in(box.text):
                self._loaded[name] = saved  # both sides came to the same
            self._saved[name] = saved
            self._mark(name)
        self._describe(policy.read_only)
        self._offer(proxy.profile)
        self._try()

    def _offer(self, profile: Profile) -> None:
        """Rules are never loosened by an upgrade, so say what a new version of the recipe has."""
        line, missing = self.query_one("#missing", Static), missing_reads(profile)
        line.display = profile.policy.read_only and bool(missing)
        if line.display:
            title, rules = RECIPES[profile.recipe].title, ", ".join(missing)
            line.update(
                Text.assemble(
                    ("+", f"bold {style.AMBER}"),
                    (f" also lets by what the {title} recipe does now: ", style.MUTED),
                    (rules, style.TEXT),
                )
            )

    async def action_add_missing(self) -> None:
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy is None or not self.query_one("#missing").display:
            return

        def change(profile: Profile) -> Profile | None:
            if not (missing := missing_reads(profile)):
                return None
            policy = profile.policy
            policy.read_only_allow = [*policy.read_only_allow, *missing]
            return profile

        await self.save()
        try:
            self.prehole.store.update(self.slug, change)
        except (StoreError, ValidationError, OSError) as error:
            self.notify(clean(str(error)), markup=False, severity="error")
            return
        await self.prehole.supervisor.refresh()
        self.refresh_view()
        self.notify("rules saved", timeout=2)

    def action_read_only(self) -> None:
        for toggle in self.query(Toggle):
            toggle.action_flip()

    def _dirty(self, name: str) -> bool:
        return rules_in(self.query_one(f"#{name}", TextArea).text) != self._loaded.get(name)

    def _conflict(self, name: str) -> bool:
        """Whether a list was changed elsewhere and also edited here."""
        saved = self._saved.get(name)
        mine = rules_in(self.query_one(f"#{name}", TextArea).text)
        return saved != self._loaded.get(name) and saved != mine and self._dirty(name)

    def _mark(self, name: str) -> None:
        """Say under a box what is wrong with it, or else its hint."""
        box = self.query_one(f"#{name}", TextArea)
        hint = next(hint for key, _, hint in LISTS if key == name)
        problem = (
            problem_in(rules_in(box.text), graphql=name == "read_only_allow")
            if box.has_class("-bad")
            else ""
        )
        note = clean(problem) if problem else hint
        colour = style.ROSE if problem else style.MUTED
        if not problem and self._conflict(name):
            note, colour = "changed elsewhere", style.GOLD
        box.border_subtitle = Content(f" {note} ")
        box.styles.border_subtitle_color = colour

    def _describe(self, read_only: bool) -> None:
        words = Text()
        words.append("read-only", f"bold {style.TEAL if read_only else style.TEXT}")
        words.append(
            "   only GET, HEAD, OPTIONS and what the last list names go through"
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
            lists[name] = [
                line for line in lines if not problem_in([line], graphql=name == "read_only_allow")
            ]
        return Policy(read_only=self.query_one(Toggle).value, **lists)

    def _try(self) -> None:
        line = self.query_one("#try", Input).value
        self.query_one("#verdict", Static).update(verdict(self._draft(), line))

    async def save(self, *, overwrite: bool = False, read_only: bool | None = None) -> None:
        """Save what the person changed; a box with a bad rule is marked and kept as it is."""
        changes: dict[str, object] = {} if read_only is None else {"read_only": read_only}
        for name, _, _ in LISTS:
            box = self.query_one(f"#{name}", TextArea)
            rules = rules_in(box.text)
            problem = problem_in(rules, graphql=name == "read_only_allow")
            box.set_class(bool(problem), "-bad")
            if self._dirty(name) and not problem:
                changes[name] = rules
        wrote, held = False, False

        def change(profile: Profile) -> Profile | None:
            nonlocal wrote, held
            for name, _, _ in LISTS:
                self._saved[name] = list(getattr(profile.policy, name))
                if name in changes and not overwrite and self._conflict(name):
                    del changes[name]  # what was done elsewhere is not dropped unasked
                    held = True
            for key, value in changes.items():
                wrote = wrote or getattr(profile.policy, key) != value
                setattr(profile.policy, key, value)
            return profile if wrote else None

        try:
            if changes:
                self.prehole.store.update(self.slug, change)
        except (StoreError, ValidationError, OSError) as error:
            self.notify(clean(str(error)), markup=False, severity="error")
            return
        for name, _, _ in LISTS:
            if name in changes:
                self._loaded[name] = self._saved[name] = cast("list[str]", changes[name])
            self._mark(name)
        if held:
            self.notify("not saved: changed elsewhere · ctrl+s saves yours", severity="warning")
        if not wrote:
            return
        await self.prehole.supervisor.refresh()
        self.notify("rules saved", timeout=2)

    async def save_pending(self) -> str | None:
        """Save what can be saved; say which list could not be."""
        if not self._loaded or not self.query(Toggle):
            return None  # never filled, so nothing was edited
        await self.save()
        for name, title, _ in LISTS:
            if not self._dirty(name):
                continue
            if self._conflict(name):
                why = "was changed elsewhere"
            elif problem_in(
                rules_in(self.query_one(f"#{name}", TextArea).text),
                graphql=name == "read_only_allow",
            ):
                why = "has a rule that cannot be read"
            else:
                why = "could not be written"
            return f"the “{title}” list {why}, so your edit is not saved."
        return None

    async def on_toggle_changed(self, event: Toggle.Changed) -> None:
        self._describe(event.value)
        self._try()
        await self.save(read_only=event.value)
        if event.value:
            self.prehole.found("read-only")

    def on_text_area_changed(self, event: TextArea.Changed) -> None:
        if event.text_area.id in self._loaded:
            self._mark(event.text_area.id)
        self._try()

    def on_input_changed(self, event: Input.Changed) -> None:
        self._try()
        if len(event.value.split()) > 1:
            self.prehole.found("try-rule")

    async def on_descendant_blur(self, event: events.DescendantBlur) -> None:
        # leaving the screen blurs a box too, when there is nothing left to read
        if isinstance(event.widget, TextArea) and self.query(Toggle):
            await self.save()
            self.refresh_view()  # a box that was left alone can now show outside changes

    async def action_save(self) -> None:
        await self.save(overwrite=True)

    def action_try_it(self) -> None:
        self.query_one("#try", Input).focus()

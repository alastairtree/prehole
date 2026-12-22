"""The surface: home. Every hole, and what is falling into each."""

from __future__ import annotations

import random
from collections.abc import Iterable
from typing import TYPE_CHECKING, ClassVar, cast

from rich.text import Text
from textual.binding import Binding, BindingType
from textual.containers import Center, Horizontal, Vertical, VerticalScroll
from textual.widget import Widget
from textual.widgets import Static

from prehole import style
from prehole.engine.events import Event, EventKind, Verdict
from prehole.engine.server import ProxyState
from prehole.tui.base import ROOMY, DepthScreen, Keys, every
from prehole.tui.card import BrokenCard, Card, ProxyCard
from prehole.tui.hole import Hole

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp

WIDE = 100  # columns: under this there is no room for the hole
_TIP_SECONDS = 20

TIPS = (
    "r makes a proxy read-only:\nlet a curious tool look",
    "c copies the lines that\npoint a tool here",
    "Mind the gap.",
    "ctrl+p finds any action\non any proxy",
    "s shares a profile,\nnever its secrets",
    "in traffic, / takes words:\npost 5xx refused",
    "It's like a hole, but before.",
    "inside a request,\ny copies it as curl",
    "inside a request,\nx refuses calls like it",
    "d digs a second door\nto the same place",
    "m holds everything still",
    "What goes down\nis written down.",
)
ALL_SHUT = Text.assemble(
    ("all shut", style.ROSE),
    "\n",
    ("space", f"bold {style.AMBER}"),
    (" opens one", style.MUTED),
)

# nothing to open with space: every proxy is shut because its port is taken, or broke otherwise
PORT_TAKEN = Text.assemble(
    ("all shut", style.ROSE),
    "\n",
    ("e", f"bold {style.AMBER}"),
    (" changes a taken port", style.MUTED),
)
ALL_FAILED = Text.assemble(
    ("all shut", style.ROSE),
    "\n",
    ("space", f"bold {style.AMBER}"),
    (" tries again", style.MUTED),
)

PITCH = (
    "Prehole opens a local door to an API, does the hard sign-in for you,\n"
    "and shows every request that goes through."
)


class DocsLink(Static):
    """`docs ↗`: the guides on the web. A click or `D` opens them."""

    DEFAULT_CSS = f"""
    DocsLink {{ width: auto; height: 1; padding: 0 1; }}
    DocsLink:hover {{ background: {style.RIM}; }}
    """

    def __init__(self) -> None:
        super().__init__(
            Text.assemble(("docs ↗", f"underline {style.TEXT}"), ("  D", f"bold {style.AMBER}"))
        )

    def on_click(self) -> None:
        cast("PreholeApp", self.app).action_docs()


class Surface(DepthScreen):
    """The list of proxies, with the big hole beside it."""

    DEFAULT_CSS = f"""
    Surface #main {{ height: 1fr; }}
    Surface #left {{ width: 34; padding: 0 1; }}
    Surface #left Hole {{ margin-top: 1; }}
    Surface #totals {{ margin-top: 1; width: 32; text-align: center; }}
    Surface #tip {{ margin-top: 1; width: 32; text-align: center; color: {style.MUTED}; }}
    Surface #left Center {{ height: auto; margin-top: 1; }}
    Surface.short #left Hole {{ height: 13; margin-top: 0; }}
    Surface #cards {{ width: 1fr; padding: 0 1 0 0; scrollbar-size-vertical: 1; }}
    Surface.narrow #left {{ display: none; }}
    Surface.narrow #cards {{ padding: 0 1; }}
    Surface #first {{ height: 1fr; align: center middle; }}
    Surface.short #first {{ padding-top: 1; }}
    Surface #first Center {{ height: 1fr; max-height: 22; }}
    Surface #first Hole {{ width: 56; height: 100%; }}
    Surface #first Static {{ width: 100%; text-align: center; }}
    Surface #pitch {{ color: {style.TEXT}; margin-top: 1; }}
    Surface #start {{ margin: 1 0 0 0; }}
    Surface #first > Center {{ margin-bottom: 0; }}
    Surface #first > #docs {{ height: auto; margin: 1 0; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("n", "new", "new proxy"),
        Binding("enter", "start", "start", show=False),
    ]
    KEYS: ClassVar[Keys] = [("n", "new")]

    def __init__(self) -> None:
        super().__init__()
        self._cards: dict[str, ProxyCard] = {}
        self._broken: dict[str, BrokenCard] = {}
        self._tip = random.randrange(len(TIPS))  # noqa: S311
        self._empty: bool | None = None
        self._shut: Text | None = None  # the tip, while nothing is open

    @property
    def crumb(self) -> str:
        return "surface"

    def body(self) -> Iterable[Widget]:
        motion = self.prehole.motion
        with Vertical(id="first") as first:
            with Center():
                yield Hole(motion=motion, id="deep")
            yield Static(PITCH, id="pitch")
            yield Static(
                Text.assemble(
                    ("enter", f"bold {style.AMBER}"), (" starts the wizard", style.MUTED)
                ),
                id="start",
            )
            with Center(id="docs"):
                yield DocsLink()
        first.display = False
        with Horizontal(id="main"):
            with Vertical(id="left"):
                yield Hole(motion=motion, id="hole")
                yield Static(id="totals")
                yield Static(TIPS[self._tip], id="tip")
                with Center():
                    yield DocsLink()
            yield VerticalScroll(id="cards", can_focus=False)

    def on_mount(self) -> None:
        self.set_class(self.app.size.width < WIDE, "narrow")
        self.set_class(self.app.size.height < ROOMY, "short")
        self.reconcile()
        every(self, 1, self._second)
        every(self, _TIP_SECONDS, self._next_tip)
        every(self, 1.7, self._drip)
        super().on_mount()

    def on_resize(self) -> None:
        self.set_class(self.size.width < WIDE, "narrow")
        self.set_class(self.size.height < ROOMY, "short")

    def on_screen_resume(self) -> None:
        self.reconcile()
        self._ensure_focus()
        super().on_screen_resume()

    # -- keeping up

    def reconcile(self) -> None:
        """Make the cards match the supervisor's proxies and broken files."""
        proxies = self.prehole.supervisor.proxies
        broken = {entry.slug: entry for entry in self.prehole.supervisor.broken}
        empty = not proxies and not broken
        if empty is not self._empty:
            self._show_first(empty)
        cards = self.query_one("#cards", VerticalScroll)
        focused = self.focused
        gone: list[Card] = [
            *(self._cards.pop(s) for s in list(self._cards) if s not in proxies),
            *(self._broken.pop(s) for s in list(self._broken) if s not in broken),
        ]
        if isinstance(focused, Card) and focused in gone:
            order = [c for c in cards.children if isinstance(c, Card)]
            at = order.index(focused)
            rest = [c for c in order[at:] if c not in gone] or [
                c for c in order[:at] if c not in gone
            ][::-1]
            self.set_focus(rest[0] if rest else None)
        for card in gone:
            card.remove()

        order_of = sorted(proxies, key=lambda s: (proxies[s].profile.listen.port or 1 << 16, s))
        for i, slug in enumerate(order_of):
            if slug not in self._cards:
                card = ProxyCard(slug)
                later = next((self._cards[s] for s in order_of[i + 1 :] if s in self._cards), None)
                first_broken = next(iter(self._broken.values()), None)
                cards.mount(card, before=later or first_broken)
                self._cards[slug] = card
            elif self._cards[slug].is_mounted:
                self._cards[slug].update()
        for slug, entry in broken.items():
            if slug not in self._broken:
                self._broken[slug] = BrokenCard(entry)
                cards.mount(self._broken[slug])
            else:
                self._broken[slug].set_broken(entry)
        self._totals()
        self._all_shut()
        if self.focused is None:
            self.call_after_refresh(self._ensure_focus)
        self.refresh_keys()

    def _all_shut(self) -> None:
        """With nothing open nothing can go down, and the hole shows it."""
        proxies = list(self.prehole.supervisor.proxies.values())
        shut = bool(proxies) and not any(p.state is ProxyState.RUNNING for p in proxies)
        self.query_one("#hole", Hole).set_closed(shut)
        tip = None
        if shut:
            if any(p.state is ProxyState.STOPPED for p in proxies):
                tip = ALL_SHUT
            elif any("port" in p.error for p in proxies):
                tip = PORT_TAKEN
            else:
                tip = ALL_FAILED
        if tip is not self._shut:
            self._shut = tip
            self.query_one("#tip", Static).update(tip or TIPS[self._tip])

    def _show_first(self, empty: bool) -> None:
        self._empty = empty
        first = self.query_one("#first")
        first.display = empty
        self.query_one("#main").display = not empty
        if empty:
            self.set_focus(None)
            if self.prehole.motion:
                hole = self.query_one("#deep", Hole)
                hole.styles.opacity = 0.0
                hole.styles.animate("opacity", 1.0, duration=1.2)

    def _ensure_focus(self) -> None:
        if self.focused is None:
            cards = self.query(Card)
            if cards:
                cards.first().focus()

    def focus_proxy(self, slug: str) -> None:
        self.reconcile()
        if card := self._cards.get(slug):
            self.call_after_refresh(card.focus)

    def traffic(self, events: list[Event]) -> None:
        hole = self.query_one("#hole", Hole)
        changed = False
        touched: set[str] = set()
        for event in events:
            if event.kind in (EventKind.PROXY, EventKind.TOKEN):
                changed = True
                continue
            exchange = event.exchange
            card = self._cards.get(event.profile)
            if exchange is None or card is None or not card.is_mounted:
                continue
            if event.kind is EventKind.STARTED:
                hole.drop(
                    style.method_style(exchange.method),
                    refused=exchange.verdict is not Verdict.FORWARDED,
                )
            card.traffic(event)
            touched.add(event.profile)
        if changed:
            self.reconcile()
            return
        for slug in touched:
            self._cards[slug].query_one("#second").refresh()
        if touched:
            self._totals()

    def _second(self) -> None:
        """Age the sparklines and countdowns, and notice broken files."""
        broken = {e.slug: e for e in self.prehole.supervisor.broken}
        shown = {s: c.broken for s, c in self._broken.items()}
        if broken != shown or set(self.prehole.supervisor.proxies) != set(self._cards):
            self.reconcile()
            return
        if not self.is_current:
            return
        for card in self._cards.values():
            if card.is_mounted:
                card.draw_title()
                for line in card.query("#second, #third"):
                    line.refresh()

    def _totals(self) -> None:
        stats = [p.stats for p in self.prehole.supervisor.proxies.values()]
        total = sum(s.total for s in stats)
        refused = sum(s.denied + s.unauthorized for s in stats)
        out = Text()
        out.append(f"{total:,}", f"bold {style.TEXT}")
        out.append(
            " request down the hole" if total == 1 else " requests down the hole", style.MUTED
        )
        out.append("\n")
        if refused:
            out.append(f"⊘ {refused:,} refused", style.ROSE).append(" · ", style.RIM)
        out.append(f"{style.human_bytes(sum(s.bytes_out for s in stats))} back up", style.MUTED)
        self.query_one("#totals", Static).update(out)

    def _next_tip(self) -> None:
        self._tip = (self._tip + 1) % len(TIPS)
        if self._shut is None:
            self.query_one("#tip", Static).update(TIPS[self._tip])

    def _drip(self) -> None:
        """The first-start hole is not quite empty."""
        if self._empty and self.is_current:
            colour = random.choice((style.TEAL, style.TEAL, style.VIOLET, style.GOLD))  # noqa: S311
            self.query_one("#deep", Hole).drop(colour)

    # -- keys

    def keys_now(self) -> Keys:
        if self._empty:
            return [("enter", "start"), ("q", "quit")]
        focused = self.focused
        if isinstance(focused, ProxyCard):
            return focused.keys()
        return super().keys_now()

    def action_new(self) -> None:
        self.prehole.new_proxy()

    def action_start(self) -> None:
        if self._empty:
            self.prehole.new_proxy()

    def action_move(self, step: int) -> None:
        cards = [c for c in self.query_one("#cards").children if isinstance(c, Card)]
        if not cards:
            return
        focused = self.focused
        at = cards.index(focused) if isinstance(focused, Card) and focused in cards else 0
        cards[max(0, min(len(cards) - 1, at + step))].focus()

    def action_climb(self) -> None:
        """There is nothing above the surface."""

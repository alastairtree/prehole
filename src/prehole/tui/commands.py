"""The command palette: every action, for every proxy."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from functools import partial
from typing import TYPE_CHECKING, cast

from textual.command import DiscoveryHit, Hit, Hits, Provider
from textual.content import Content
from textual.dom import DOMNode
from textual.screen import Screen

from prehole.engine.server import ProxyState
from prehole.store import missing_secrets
from prehole.tui import card, tunnel
from prehole.tui.guide import bound, key_names
from prehole.tui.traffic import clean

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp

Command = tuple[str, str, Callable[[], object]]  # title, one line of help, what to do


def commands(app: PreholeApp) -> Iterator[Command]:
    proxies = sorted(app.supervisor.proxies.items(), key=lambda item: item[1].profile.name.lower())
    for slug, proxy in proxies:
        name = clean(proxy.profile.name)
        up = proxy.state is ProxyState.RUNNING
        read_only = proxy.profile.policy.read_only
        yield f"{name}: dig in", "watch its traffic", partial(app.dig, slug)
        yield (
            f"{name}: {'shut' if up else 'open'}",
            "stop listening" if up else "start listening",
            partial(card.toggle_open, app, slug),
        )
        if proxy.profile.oauth:
            yield f"{name}: sign in", "in the browser", partial(card.sign_in, app, slug)
        elif missing_secrets(proxy.profile, proxy.secrets):
            yield f"{name}: add its key", "it needs one", partial(card.sign_in, app, slug)
        yield f"{name}: connect", "copy the settings for a tool", partial(card.copy_env, app, slug)
        if proxy.profile.tunnel.via:
            yield f"{name}: try the tunnel", "again, now", partial(tunnel.poke, app, slug)
        yield (
            f"{name}: read-only {'off' if read_only else 'on'}",
            "let writes through" if read_only else "refuse anything that writes",
            partial(card.toggle_read_only, app, slug),
        )
        yield f"{name}: duplicate", "a second one like it", partial(card.duplicate, app, slug)
        yield f"{name}: edit settings", "everything about it", partial(app.dig, slug, "settings")
        yield f"{name}: share", "a link without any secrets", partial(card.share, app, slug)
        yield f"{name}: fill in (remove)", "asks first", partial(card.remove, app, slug)
    yield "new proxy", "dig a new hole", app.new_proxy
    yield "prehole exploration guide", "what you have found so far", app.action_exploration_guide
    yield "where am i", "the levels of the hole, and yours", app.action_where_am_i
    yield "open the docs", "the guides, on the web", app.action_docs
    yield "motion on or off", "hold everything still", app.action_motion
    yield "keys and marks", "the ? screen", app.action_guide
    yield "quit", "shut every hole and leave", app.action_quit


def here(app: PreholeApp, screen: Screen, focused: DOMNode | None) -> Iterator[Command]:
    """What the keys of this screen and the focused widget do."""
    node = focused or screen
    while node is not None and node is not app:
        # a card's actions are already listed for every proxy, by name
        if not isinstance(node, card.ProxyCard):
            for binding in bound(node):
                surface = getattr(node, "crumb", "") == "surface"
                if binding.show and not (surface and binding.action == "climb"):
                    run = partial(app.run_action, binding.action, node)
                    yield binding.description, f"key {key_names(binding)}", run
        node = node.parent


class ProxyCommands(Provider):
    @property
    def _app(self) -> PreholeApp:
        return cast("PreholeApp", self.app)

    def _all(self) -> Iterator[Command]:
        """Here first, then every proxy, each title once."""
        seen: set[str] = set()
        for found in (here(self._app, self.screen, self.focused), commands(self._app)):
            for title, help_, run in found:
                if title not in seen:
                    seen.add(title)
                    yield title, help_, run

    async def discover(self) -> Hits:
        for title, help_, run in self._all():
            # as Content, so that brackets in a name are not read as markup
            yield DiscoveryHit(Content(title), run, text=title, help=help_)

    async def search(self, query: str) -> Hits:
        matcher = self.matcher(query)
        for title, help_, run in self._all():
            if score := matcher.match(title):
                yield Hit(score, matcher.highlight(title), run, text=title, help=help_)

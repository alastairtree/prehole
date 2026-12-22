"""Who prehole is to the backend: the sign-in and its token, or the secrets in headers."""

from __future__ import annotations

import os
import time
from typing import TYPE_CHECKING, ClassVar, cast
from urllib.parse import urlsplit

from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import VerticalScroll
from textual.content import Content
from textual.widget import Widget
from textual.widgets import Input, Static

from prehole import style
from prehole.auth.base import AuthState, AuthStatus, SignInRequired
from prehole.auth.discovery import AuthError
from prehole.auth.oauth import logout
from prehole.profile import Profile
from prehole.secrets import Secrets
from prehole.store import StoreError, placeholders
from prehole.tui.base import every
from prehole.tui.dialogs import Confirm
from prehole.tui.stops import ARROWS
from prehole.tui.traffic import clean
from prehole.tunnel import TunnelError

if TYPE_CHECKING:
    from prehole.tui.app import PreholeApp
    from prehole.tui.base import Keys

_STATES = {
    AuthState.READY: ("●", style.TEAL, "signed in"),
    AuthState.REFRESHING: ("◌", style.AMBER, "refreshing"),
    AuthState.SIGN_IN: ("◌", style.GOLD, "sign-in needed"),
    AuthState.NONE: ("○", style.MUTED, "nothing to sign in to"),
}


def life_bar(left: float, width: int = 40) -> Text:
    """How much of a lifetime is left, as a bar."""
    filled = round(max(0.0, min(1.0, left)) * width)
    return Text("━" * filled, style.AMBER).append("━" * (width - filled), style.RIM)


def about(profile: Profile) -> Text:
    """Whose credentials these are: the ones prehole uses towards the backend."""
    host = clean(urlsplit(profile.url).netloc)
    local = profile.local_auth.mode != "none"
    theirs = ": they use the local credentials under 2 connect." if local else "."
    if profile.oauth:
        return Text(
            f"Prehole adds this token to every request it sends to {host}, and renews it. "
            f"Tools never see it{theirs}"
        )
    if profile.headers.set:
        return Text(
            f"Prehole adds these to every request it sends to {host}. Tools never see them{theirs}"
        )
    return Text(
        f"Prehole adds nothing to requests to {host}. If it needs a key, set add headers "
        "under 5 settings, e.g. Authorization: Bearer {secret:token}, then give the value here."
    )


class SignInTab(VerticalScroll, can_focus=True):
    """The token's life for OAuth; the secrets that fill the headers otherwise."""

    DEFAULT_CSS = f"""
    SignInTab {{ padding: 0 1; scrollbar-size-vertical: 1; }}
    SignInTab:focus {{ background-tint: 0%; }}
    SignInTab #about {{ color: {style.MUTED}; height: auto; padding: 0 1; margin-bottom: 1; }}
    Dig.short SignInTab #about {{ margin-bottom: 0; }}
    SignInTab .box {{
        border: round {style.RIM}; border-title-color: {style.MUTED};
        padding: 0 1; height: auto; margin-bottom: 1;
    }}
    SignInTab:focus .box {{ border: round {style.AMBER}; }}
    SignInTab Input {{
        height: 3; border: round {style.RIM}; padding: 0 1; background: {style.BG};
        width: 60; max-width: 100%; border-title-color: {style.MUTED};
    }}
    SignInTab Input:focus {{ border: round {style.AMBER}; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("l", "sign_in", "sign in"),
        Binding("u", "renew", "refresh the token now"),
        Binding("o", "sign_out", "sign out"),
        Binding("enter", "screen.step(1)", "into the page", show=False),
        *ARROWS,
    ]
    OAUTH_KEYS: ClassVar[Keys] = [
        ("←→", "tabs"),
        ("l", "sign in"),
        ("u", "refresh now"),
        ("o", "sign out"),
        ("escape", "climb up"),
    ]
    OTHER_KEYS: ClassVar[Keys] = [("←→", "tabs"), ("↑↓", "keys"), ("escape", "climb up")]
    INPUT_KEYS: ClassVar[Keys] = [("enter", "save"), ("escape", "leave the field")]

    def __init__(self, slug: str) -> None:
        super().__init__()
        self.slug = slug
        self.KEYS: Keys = self.OTHER_KEYS
        self.status: AuthStatus | None = None
        self._boxes: dict[str, Input] = {}  # by secret name
        self._made = 0

    @property
    def prehole(self) -> PreholeApp:
        return cast("PreholeApp", self.app)

    def primary(self) -> Widget:
        return self

    def _names(self) -> list[str]:
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy is None or proxy.profile.oauth:
            return []
        return sorted(name for kind, name in placeholders(proxy.profile) if kind == "secret")

    def compose(self) -> ComposeResult:
        yield Static(id="about")
        card = Static(id="card", classes="box")
        yield card
        self._boxes = {name: self._box(name) for name in self._names()}
        yield from self._boxes.values()

    def _box(self, name: str) -> Input:
        box = Input(password=True, id=f"secret-{self._made}", name=name)
        self._made += 1
        box.border_title = Content(f" new value for {clean(name)} ")
        box.__dict__["KEYS"] = self.INPUT_KEYS
        return box

    def _sync_boxes(self) -> None:
        """One box for each secret the headers name now, keeping what is typed in the others."""
        names = self._names()
        if names == sorted(self._boxes):
            return
        for name in set(self._boxes) - set(names):
            box = self._boxes.pop(name)
            if box.has_focus:
                self.focus()
            box.remove()
        previous: Widget = self.query_one("#card")
        for name in names:
            if name not in self._boxes:
                self._boxes[name] = self._box(name)
                self.mount(self._boxes[name], after=previous)
            previous = self._boxes[name]

    def on_mount(self) -> None:
        self.refresh_view()
        every(self, 1, self.refresh_view)

    def refresh_view(self) -> None:
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        if proxy is None or not self.query("#card"):
            return
        self._sync_boxes()
        card = self.query_one("#card", Static)
        profile = proxy.profile
        self.query_one("#about", Static).update(about(profile))
        if profile.oauth is None:
            self.KEYS = self.OTHER_KEYS
            card.border_title = " backend credentials "
            card.update(self._headers())
            return
        self.KEYS = self.OAUTH_KEYS
        card.border_title = " backend sign-in "
        self.status = proxy.authenticator.status()
        card.update(self._token(self.status, profile.oauth.issuer or profile.oauth.token_url))

    def _token(self, status: AuthStatus, issuer: str) -> Text:
        glyph, colour, words = _STATES[status.state]
        out = Text(f"{glyph} ", colour).append(words, f"bold {colour}")
        if status.user and status.state is not AuthState.SIGN_IN:
            out.append(" as ", style.MUTED).append(clean(status.user), f"bold {style.TEXT}")
        out.append("\n")
        if status.detail:
            out.append(clean(status.detail) + "\n", style.MUTED)
        now = time.time()

        def fact(label: str, value: str) -> None:
            out.append(f"{label:<16}", style.MUTED).append(value + "\n", style.TEXT)

        out.append("\n")
        if status.expires_at is not None and status.obtained_at is not None:
            life = max(1.0, status.expires_at - status.obtained_at)
            left = status.expires_at - now
            out.append(f"{'token':<16}", style.MUTED)
            out.append_text(life_bar(left / life, max(10, min(40, self.size.width - 36))))
            label = f"  {style.human_age(left)} left" if left > 0 else "  expired"
            out.append(label + "\n", style.TEXT)
        if status.obtained_at is not None:
            fact("obtained", f"{style.human_age(now - status.obtained_at)} ago")
        if status.signed_in_at is not None:
            fact("signed in", f"{style.human_age(now - status.signed_in_at)} ago")
        if status.refresh_expires_at is not None:
            left = status.refresh_expires_at - now
            fact("session ends", f"in {style.human_age(left)}" if left > 0 else "it has ended")
        fact("provider", clean(issuer))
        out.rstrip()
        return out

    def _headers(self) -> Text:
        proxy = self.prehole.supervisor.proxies[self.slug]
        needed = sorted(placeholders(proxy.profile))
        out = Text()
        if not proxy.profile.headers.set:
            return out.append("○ nothing to manage", style.MUTED)
        for name, value in proxy.profile.headers.set.items():
            shown = clean(value) if "{" in value else "set in the profile"
            out.append(f"{clean(name)}: ", style.MUTED).append(shown + "\n", style.TEXT)
        if needed:
            out.append("\n")
        for kind, name in needed:
            have = proxy.secrets.values.get(name) if kind == "secret" else os.environ.get(name)
            out.append("● " if have else "◌ ", style.TEAL if have else style.GOLD)
            out.append(clean(name), style.TEXT)
            where = "secret" if kind == "secret" else "environment variable"
            out.append(f"  {where}, {'set' if have else 'missing'}\n", style.MUTED)
        out.rstrip()
        return out

    def save_pending(self) -> str | None:
        """A typed secret is only saved when submitted, so say which one is waiting."""
        name = next((name for name, box in self._boxes.items() if box.value), None)
        return None if name is None else f"a new value for {clean(name)} is not saved yet."

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        name, value = event.input.name, event.value
        if not name or not value:
            return

        def change(secrets: Secrets) -> None:
            secrets.values = {**secrets.values, name: value}

        store = self.prehole.store
        try:
            store.load(self.slug)
            with store.secrets_lock(self.slug):
                store.load(self.slug)  # a removed profile must not get a secrets file back
                store.update_secrets(self.slug, change)
        except (StoreError, OSError) as error:
            self.notify(clean(str(error)), markup=False, severity="error")
            return
        event.input.value = ""
        await self.prehole.supervisor.refresh()
        self.refresh_view()
        self.notify(f"{clean(name)} saved", markup=False, timeout=2)
        self.focus()

    def _oauth(self) -> bool:
        proxy = self.prehole.supervisor.proxies.get(self.slug)
        return bool(proxy and proxy.profile.oauth)

    def action_sign_in(self) -> None:
        if self._oauth():
            self.prehole.sign_in(self.slug)

    @work(exclusive=True, group="renew")
    async def action_renew(self) -> None:
        if not self._oauth():
            return
        authenticator = self.prehole.supervisor.proxies[self.slug].authenticator
        try:
            # telling it the backend refused the current token is how it is asked for a new one
            changed = await authenticator.rejected(await authenticator.headers())
        except (SignInRequired, AuthError, StoreError, TunnelError, OSError) as error:
            self.notify(clean(str(error)), markup=False, severity="warning")
        else:
            said = "token refreshed" if changed else "the token was refreshed just now"
            self.notify(said, timeout=3)
        self.refresh_view()

    def action_sign_out(self) -> None:
        if not self._oauth():
            return

        async def answer(yes: bool | None) -> None:
            if not yes:
                return
            try:
                await logout(self.slug, self.prehole.store, self.prehole.supervisor.tunnels)
            except (StoreError, TunnelError, OSError) as error:
                self.notify(clean(str(error)), markup=False, severity="error")
                return
            await self.prehole.supervisor.refresh()
            self.refresh_view()
            self.notify("signed out", timeout=2)

        self.app.push_screen(
            Confirm("sign out", "Requests will be refused until you sign in again.", "sign out"),
            answer,
        )

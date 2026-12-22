"""What `add` finds out: by looking at the API, and by asking for its secrets."""

from __future__ import annotations

import asyncio
import sys
from typing import TYPE_CHECKING

import typer

from prehole.cli.auth import encode_basic
from prehole.cli.common import CliError, note, printable

if TYPE_CHECKING:
    from prehole.auth.discovery import ProbeResult
    from prehole.profile import Profile, Tunnel
    from prehole.recipes import Recipe


async def _look_from_there(
    url: str, insecure: bool, ask: bool, tunnel: Tunnel, kept: dict[str, str]
) -> ProbeResult | None:
    """`probe` through the tunnel; None, having said why, when it does not open."""
    from prehole.auth.discovery import probe
    from prehole.cli.ask import terminal_asker
    from prehole.paths import Home
    from prehole.profile import Backend
    from prehole.tunnel import TunnelPool, TunnelState

    pool = TunnelPool(terminal_asker if ask else None)
    lease = pool.lease(
        tunnel, Home.default(), slug="NAME", secrets=lambda: kept, save=kept.__setitem__
    )
    try:
        status = await lease.ready()
        if status.state is not TunnelState.OPEN:
            why = printable(lease.tunnel.status.detail)
            note(f"The tunnel is not up: {why}. Adding it anyway: try prehole tunnel.")
            return None
        return await probe(url, Backend(verify_tls=not insecure), lease)
    finally:
        await pool.close()


def have_a_look(
    url: str, insecure: bool, ask: bool, tunnel: Tunnel | None, kept: dict[str, str]
) -> tuple[bool, str, str]:
    """Look at the API; returns (skip the TLS check, issuer found, how it wants sign-in)."""
    from prehole.auth.discovery import probe
    from prehole.profile import Backend

    note("Having a look at it...")
    if tunnel is None:
        result = asyncio.run(probe(url, Backend(verify_tls=not insecure)))
    else:
        found = asyncio.run(_look_from_there(url, insecure, ask, tunnel, kept))
        if found is None:
            return insecure, "", ""
        result = found
    if not result.reachable:
        note(f"Could not reach it ({printable(result.detail)}). Adding it anyway.")
        return insecure, "", ""
    if result.summary:
        note(printable(result.summary))
    if result.tls_error and not insecure:
        note("Its TLS certificate is not trusted here.")
        if ask and typer.confirm("Skip checking it for this API?", default=False):
            insecure = True
        else:
            note("Requests will fail until you trust it (backend.ca_file) or use --insecure.")
    return insecure, result.issuer if result.auth == "oidc" else "", result.auth


def ask_secrets(profile: Profile, recipe: Recipe, stdin: bool, ask: bool) -> dict[str, str]:
    from prehole.secrets import Secrets
    from prehole.store import missing_secrets

    needed = missing_secrets(profile, Secrets())
    values: dict[str, str] = {}
    if stdin:
        if len(needed) != 1:
            raise CliError(f"--secret-stdin fills exactly one secret; this needs {len(needed)}")
        value = sys.stdin.read().rstrip("\r\n")
        if not value:
            raise CliError("nothing came in on stdin")
        values[needed[0]] = value
    elif ask:
        labels = {p.name: p for p in recipe.secret_prompts}
        for key in needed:
            prompt = labels.get(key)
            if prompt and prompt.help_url:
                note(f"Get one at {prompt.help_url}")
            if key == "basic":
                user = typer.prompt("Username for the API")
                value = f"{user}:{typer.prompt('Password', hide_input=True)}"
            else:
                label = prompt.label if prompt else key
                value = typer.prompt(
                    f"{label} (hidden, Enter to skip)",
                    hide_input=True,
                    default="",
                    show_default=False,
                )
            if value:
                values[key] = value
    if ":" in values.get("basic", ""):
        values["basic"] = encode_basic(values["basic"])
    return values

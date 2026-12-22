"""Looking at what there is: ls, show, status, path, recipes."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from prehole import style
from prehole.cli.common import (
    Json,
    Name,
    emit,
    local_url,
    note,
    open_store,
    pick,
    print_json,
    printable,
    running,
    shown_headers,
    styled,
    table,
    via_host,
)

if TYPE_CHECKING:
    from prehole.profile import Profile
    from prehole.store import Store

_EMPTY = "No proxies yet. Start with: prehole add https://api.example.com"


def auth_kind(profile: Profile) -> str:
    if profile.oauth:
        return "oauth" if profile.oauth.flow == "browser" else "client-credentials"
    return "secret" if profile.signs_requests else "none"


def token_status(store: Store, slug: str, profile: Profile) -> dict[str, Any]:
    """What a proxy would sign with, without starting one."""
    if profile.oauth is None:
        from prehole.store import missing_secrets

        if missing := missing_secrets(profile, store.secrets(slug)):
            return {"state": "sign-in", "detail": f"missing secret: {', '.join(missing)}"}
        return {"state": "ready" if profile.signs_requests else "none", "detail": ""}
    from prehole.auth.oauth import OAuthAuthenticator

    status = OAuthAuthenticator(slug, store).status()
    return {
        "state": status.state.value,
        "detail": status.detail,
        "user": status.user,
        "obtained_at": status.obtained_at,
        "expires_at": status.expires_at,
        "signed_in_at": status.signed_in_at,
        "refresh_expires_at": status.refresh_expires_at,
    }


def _flags(profile: Profile) -> str:
    policy = profile.policy
    flags = []
    if not profile.enabled:
        flags.append("disabled")
    if policy.read_only:
        flags.append(f"{style.READ_ONLY} read-only")
    if policy.allow or policy.deny:
        flags.append(f"{len(policy.allow) + len(policy.deny)} rules")
    if profile.listen.external:
        flags.append("external")
    if profile.tunnel.via:
        flags.append(f"via {via_host(profile.tunnel.via)}")
    return ", ".join(flags)


def ls(as_json: Json = False) -> None:
    """List the proxies."""
    store = open_store()
    profiles, broken = store.load_all()
    if as_json:
        print_json(
            [
                {
                    "slug": slug,
                    "name": p.name,
                    "url": local_url(p),
                    "backend": p.url,
                    "auth": auth_kind(p),
                    "enabled": p.enabled,
                    "read_only": p.policy.read_only,
                    "running": running(store.home, slug) is not None,
                    "via": p.tunnel.via,
                }
                for slug, p in profiles.items()
            ]
            + [{"slug": b.slug, "error": b.error} for b in broken]
        )
        return
    if not profiles and not broken:
        emit(_EMPTY)
        return
    rows: list[list[str | tuple[str, str]]] = []
    for slug, p in profiles.items():
        live = running(store.home, slug)
        rows.append(
            [
                (style.RUNNING, style.TEAL) if live else (style.OFF, style.MUTED),
                (slug, style.AMBER),
                printable(p.name),
                (live[1] if live else local_url(p) or "(any port)"),
                printable(p.url),
                (auth_kind(p), style.MUTED),
                (_flags(p), style.GOLD),
            ]
        )
    if rows:
        table(rows, ["", "SLUG", "NAME", "LOCAL", "BACKEND", "AUTH", ""])
    for entry in broken:
        emit(styled((style.FAILED, style.ROSE), "  ", entry.slug, "  ", printable(entry.error)))


def show(name: Name = None, as_json: Json = False) -> None:
    """Everything about one proxy, secrets excepted."""
    from prehole.recipes import client_templates
    from prehole.store import missing_secrets

    store = open_store()
    slug = pick(store, name)
    profile = store.load(slug)
    missing = missing_secrets(profile, store.secrets(slug))
    data = profile.model_dump(by_alias=True, mode="json")
    data["headers"]["set"] = shown_headers(profile.headers.set)
    live = running(store.home, slug)
    url = live[1] if live else local_url(profile)
    if as_json:
        print_json(
            {
                "slug": slug,
                "local_url": url,
                "running": live is not None,
                "missing_secrets": missing,
                "profile": data,
            }
        )
        return
    policy = profile.policy
    rows = [
        ("name", profile.name),
        ("slug", slug),
        ("backend", profile.url),
        ("local", f"{url or '(any port)'}{'  (running)' if live else ''}"),
        ("enabled", "yes" if profile.enabled else "no"),
        ("local auth", profile.local_auth.mode),
        ("sign-in", auth_kind(profile)),
    ]
    if (tunnel := profile.tunnel).via:
        jumps = f", jumping through {tunnel.jump}" if tunnel.jump else ""
        signs = ", sign-in too" if tunnel.sign_in else ""
        rows.append(("tunnel", f"via {tunnel.via}{jumps}{signs}"))
    if profile.oauth:
        o = profile.oauth
        rows += [("issuer", o.issuer or o.token_url), ("client id", o.client_id)]
        rows += [("scopes", " ".join(o.scopes))]
    rows += [("header", f"{k}: {v}") for k, v in shown_headers(profile.headers.set).items()]
    rows += [("read-only", "yes" if policy.read_only else "no")]
    rows += [("deny", rule) for rule in policy.deny]
    rows += [("allow", rule) for rule in policy.allow]
    if not profile.backend.verify_tls:
        rows.append(("tls", "the backend's certificate is NOT checked"))
    bodies = " + full bodies" if profile.logging.bodies else ""
    rows.append(("logs", ("requests" if profile.logging.access else "off") + bodies))
    env, exec_env = client_templates(profile)
    if env:
        rows.append(("sets", ", ".join(env)))
    if exec_env:
        rows.append(("sets in exec", ", ".join(exec_env)))
    if missing:
        rows.append(("missing", f"{', '.join(missing)}  (prehole secret {slug} {missing[0]})"))
    rows.append(("file", str(store.home.profile_file(slug))))
    if profile.notes:
        rows.append(("notes", profile.notes))
    table([[(k, style.MUTED), printable(v)] for k, v in rows])


_STATES = {
    "sign-in": (style.NEEDS_SIGN_IN, style.GOLD),
    "running": (style.RUNNING, style.TEAL),
    "off": (style.OFF, style.MUTED),
}


def status(name: Name = None, as_json: Json = False) -> None:
    """What is running, and whether it can sign in."""
    store = open_store()
    if name:
        slug = store.resolve(name)
        profiles, broken = {slug: store.load(slug)}, []
    else:
        profiles, broken = store.load_all()
    found: list[dict[str, Any]] = []
    for slug, profile in profiles.items():
        live = running(store.home, slug)
        found.append(
            {
                "slug": slug,
                "name": profile.name,
                "running": live is not None,
                "pid": live[0] if live else None,
                "url": live[1] if live else local_url(profile),
                "enabled": profile.enabled,
                "read_only": profile.policy.read_only,
                "auth": token_status(store, slug, profile),
                "via": profile.tunnel.via,
            }
        )
    if as_json:
        print_json(found + [{"slug": b.slug, "error": b.error} for b in broken])
        return
    if not found and not broken:
        emit(_EMPTY)
        return
    rows: list[list[str | tuple[str, str]]] = []
    for item in found:
        auth: dict[str, Any] = item["auth"]
        state = "running" if item["running"] else "off"
        glyph = _STATES["sign-in" if auth["state"] == "sign-in" else state]
        detail = auth["detail"]
        if auth.get("expires_at") and not detail:
            import time

            left = auth["expires_at"] - time.time()
            detail = f"token {'expires in ' + style.human_age(left) if left > 0 else 'expired'}"
        if item["via"]:
            detail = "  ".join(filter(None, [f"via {via_host(item['via'])}", detail]))
        rows.append(
            [
                glyph,
                (item["slug"], style.AMBER),
                state + (f" {style.READ_ONLY}" if item["read_only"] else ""),
                item["url"] or "-",
                printable(detail),
            ]
        )
    if rows:
        table(rows)
    for entry in broken:
        emit(styled((style.FAILED, style.ROSE), "  ", entry.slug, "  ", printable(entry.error)))


def path(name: Name = None) -> None:
    """Where the files are."""
    store = open_store()
    if not name:
        print(store.home.root)
        return
    slug = store.resolve(name)
    table(
        [
            ["profile", str(store.home.profile_file(slug))],
            ["secrets", str(store.home.secrets_file(slug))],
            ["logs", str(store.home.log_dir(slug))],
        ]
    )


def recipes() -> None:
    """Ready-made starting points for `add --recipe`."""
    from prehole.recipes import RECIPES

    table([[(r.icon, style.AMBER), (r.key, style.AMBER), r.blurb] for r in RECIPES.values()])
    note("\nUse one with: prehole add --recipe <key>")

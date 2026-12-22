"""`prehole add`: a new proxy, asking only for what it cannot work out."""

from __future__ import annotations

from typing import TYPE_CHECKING, Annotated
from urllib.parse import urlsplit

import typer

from prehole import style
from prehole.cli.add_ask import ask_secrets, have_a_look
from prehole.cli.common import (
    SENSITIVE,
    CliError,
    Yes,
    emit,
    interactive,
    local_url,
    note,
    open_store,
    printable,
    styled,
    via_host,
)

if TYPE_CHECKING:
    from prehole.profile import Profile, Tunnel
    from prehole.recipes import Recipe


def _with_scheme(url: str) -> str:
    url = url.strip()
    return url if "://" in url else f"https://{url}"


def _headers(values: list[str]) -> dict[str, str]:
    headers = {}
    for item in values:
        key, sep, value = item.partition(":")
        key, value = key.strip(), value.strip()
        if not sep or not key:
            raise CliError("a header looks like 'Name: value'")
        if SENSITIVE.search(key) and "{secret:" not in value and "{env:" not in value:
            raise CliError(
                f"{key} looks like a credential, and the profile is shareable: "
                f"write it as 'Name: {{secret:NAME}}' or use --bearer / --api-key-header"
            )
        headers[key] = value
    return headers


def _check_rules(rules: list[str]) -> None:
    from prehole.engine.policy import Rule

    for rule in rules:
        try:
            Rule.parse(rule)
        except ValueError as error:
            raise CliError(str(error)) from None


def _choose_recipe() -> str:
    from prehole.recipes import RECIPES

    for recipe in RECIPES.values():
        emit(styled("  ", (f"{recipe.key:<10}", style.AMBER), recipe.blurb))
    while (key := typer.prompt("Kind of API", default="custom")) not in RECIPES:
        note(f"Pick one of: {', '.join(RECIPES)}")
    return key


def add(
    url: Annotated[str | None, typer.Argument(help="The API to put a hole in front of.")] = None,
    name: Annotated[str | None, typer.Option("--name", help="A friendly name.")] = None,
    recipe: Annotated[str | None, typer.Option("--recipe", help="See prehole recipes.")] = None,
    port: Annotated[
        int | None, typer.Option("--port", min=0, max=65535, help="0: any, each start.")
    ] = None,
    read_only: Annotated[bool, typer.Option("--read-only", help="Refuse writes.")] = False,
    allow: Annotated[list[str] | None, typer.Option("--allow", help="Rule; repeatable.")] = None,
    deny: Annotated[list[str] | None, typer.Option("--deny", help="Rule; repeatable.")] = None,
    bearer: Annotated[bool, typer.Option("--bearer", help="Send a bearer token.")] = False,
    api_key_header: Annotated[
        str | None, typer.Option("--api-key-header", help="Send an API key in this header.")
    ] = None,
    basic: Annotated[bool, typer.Option("--basic", help="Send a username and password.")] = False,
    secret_stdin: Annotated[
        bool, typer.Option("--secret-stdin", help="Read the token, key or user:password.")
    ] = False,
    header: Annotated[
        list[str] | None, typer.Option("--header", help="'Name: value'; repeatable.")
    ] = None,
    oidc_issuer: Annotated[
        str | None, typer.Option("--oidc-issuer", help="Sign in through this provider.")
    ] = None,
    client_id: Annotated[str | None, typer.Option("--client-id")] = None,
    scope: Annotated[list[str] | None, typer.Option("--scope", help="Repeatable.")] = None,
    no_local_auth: Annotated[
        bool, typer.Option("--no-local-auth", help="Clients need no password.")
    ] = False,
    insecure: Annotated[
        bool, typer.Option("--insecure", help="Do not check the backend's certificate.")
    ] = False,
    https: Annotated[bool, typer.Option("--https", help="Serve https locally.")] = False,
    login_port: Annotated[
        int | None, typer.Option("--login-port", min=0, max=65535, help="Sign-in callback.")
    ] = None,
    no_probe: Annotated[bool, typer.Option("--no-probe", help="Do not contact the API.")] = False,
    via: Annotated[
        str | None,
        typer.Option("--via", help="Send from there: user@host, or a whole ssh command."),
    ] = None,
    key_file: Annotated[
        str | None, typer.Option("--key-file", help="A private key for --via.")
    ] = None,
    jump: Annotated[
        str | None, typer.Option("--jump", help="Machines to go through first, like ssh -J.")
    ] = None,
    yes: Yes = False,
) -> None:
    """Add a proxy."""
    from prehole.recipes import RECIPES, suggest

    ask = not yes and not secret_stdin and interactive()
    if sum([bearer, basic, bool(api_key_header)]) > 1:
        raise CliError("choose one of --bearer, --api-key-header and --basic")
    if recipe and recipe not in RECIPES:
        raise CliError(f"there is no recipe {recipe!r}: {', '.join(RECIPES)}")
    extra_headers = _headers(header or [])
    tunnel = _tunnel(via, key_file, jump)
    _check_rules([*(allow or []), *(deny or [])])
    if not recipe:
        if url:
            recipe = suggest(url)
        elif ask:
            recipe = _choose_recipe()
        else:
            recipe = "custom"
    chosen = RECIPES[recipe]
    if not url:
        if chosen.url:
            url = chosen.url
        elif ask:
            url = typer.prompt(f"URL of the API (like {chosen.url_hint})")
        else:
            raise CliError("which API? prehole add <url>")
    url = _with_scheme(url)
    if ask and not name:
        name = typer.prompt("Name", default=urlsplit(url).hostname or recipe)

    probed_issuer = ""
    kept: dict[str, str] = {}  # passwords for the tunnel that are to be remembered
    if not no_probe:
        insecure, probed_issuer, found = have_a_look(url, insecure, ask, tunnel, kept)
        claimed = bearer or basic or api_key_header or oidc_issuer or extra_headers
        if found in ("bearer", "basic") and recipe == "custom" and not claimed:
            what = "a bearer token" if found == "bearer" else "a username and password"
            if ask and typer.confirm(f"It asks for {what}. Should prehole add it?", True):
                bearer, basic = found == "bearer", found == "basic"
            else:
                note(f"It asks for {what}: --{found} would let prehole hold it.")

    issuer = oidc_issuer or ""
    signs = bearer or basic or api_key_header or "Authorization" in extra_headers
    if not issuer and probed_issuer and not signs:
        if chosen.needs_oauth:
            note(f"Sign-in: {printable(probed_issuer)}")
            issuer = probed_issuer
        elif chosen.key == "custom" and ask:
            question = f"It signs people in through {printable(probed_issuer)}. Use that?"
            if typer.confirm(question, True):
                issuer = probed_issuer
        elif chosen.key == "custom":
            note(f"It can sign in through {printable(probed_issuer)}: add --oidc-issuer to use it.")
    if not issuer and chosen.needs_oauth:
        if not ask:
            raise CliError(f"the {recipe} recipe needs --oidc-issuer URL (none was found)")
        issuer = typer.prompt("Identity provider (issuer URL)")

    if issuer and chosen.key == "custom":  # so that what is said next is about signing in
        chosen = RECIPES["oidc"]
    profile = _build(chosen, url, issuer, client_id, scope, login_port, api_key_header or "")
    try:
        _apply(
            profile,
            name=name,
            headers=extra_headers,
            bearer=bearer,
            basic=basic,
            api_key_header=api_key_header if recipe != "api-key" else None,
            read_only=read_only,
            allow=allow or [],
            deny=deny or [],
            no_local_auth=no_local_auth,
            insecure=insecure,
            https=https,
            port=port,
        )
        if tunnel:
            profile.tunnel = tunnel
    except ValueError as error:
        raise CliError(_first(error)) from None
    _save(profile, chosen, port, secret_stdin, ask, kept)


def _tunnel(via: str | None, key_file: str | None, jump: str | None) -> Tunnel | None:
    if not via:
        if key_file or jump:
            raise CliError("--key-file and --jump need --via")
        return None
    from prehole.tunnel.command import parse_where

    try:
        return parse_where(via, key_file=key_file or "", jump=jump or "")
    except ValueError as error:
        raise CliError(f"--via: {error}") from None


def _first(error: ValueError) -> str:
    """One sentence from a validation error."""
    errors = getattr(error, "errors", None)
    if not errors:
        return str(error)
    first = errors()[0]
    where = ".".join(str(part) for part in first["loc"])
    message = first["msg"].removeprefix("Value error, ")
    return f"{where}: {message}" if where else message


def _build(
    recipe: Recipe,
    url: str,
    issuer: str,
    client_id: str | None,
    scopes: list[str] | None,
    login_port: int | None,
    api_key_header: str,
) -> Profile:
    from prehole.profile import OAuth

    try:
        oauth = None
        if issuer:
            options: dict = {"issuer": issuer}
            if client_id:
                options["client_id"] = client_id
            if scopes:
                options["scopes"] = scopes
            if login_port is not None:
                options["redirect_port"] = login_port
            oauth = OAuth(**options)
        elif client_id or scopes:
            raise CliError("--client-id and --scope need --oidc-issuer")
        return recipe.build(url, oauth=oauth, header=api_key_header)
    except ValueError as error:
        raise CliError(_first(error)) from None


def _apply(
    profile: Profile,
    *,
    name: str | None,
    headers: dict[str, str],
    bearer: bool,
    basic: bool,
    api_key_header: str | None,
    read_only: bool,
    allow: list[str],
    deny: list[str],
    no_local_auth: bool,
    insecure: bool,
    https: bool,
    port: int | None,
) -> None:
    from prehole.profile import Headers

    if name:
        profile.name = name
    if bearer:
        headers = {**headers, "Authorization": "Bearer {secret:token}"}
    if basic:
        headers = {**headers, "Authorization": "Basic {secret:basic}"}
    if api_key_header:
        headers = {**headers, api_key_header: "{secret:api_key}"}
    if headers:
        profile.headers = Headers(
            set={**profile.headers.set, **headers}, remove=profile.headers.remove
        )
    profile.policy.read_only = read_only
    profile.policy.allow = [*profile.policy.allow, *allow]
    profile.policy.deny = [*profile.policy.deny, *deny]
    if no_local_auth:
        profile.local_auth.mode = "none"
    if insecure:
        profile.backend.verify_tls = False
    if https:
        profile.listen.https = True
    if port is not None:
        profile.listen.port = port


def _save(
    profile: Profile,
    recipe: Recipe,
    port: int | None,
    stdin: bool,
    ask: bool,
    kept: dict[str, str],
) -> None:
    from prehole.secrets import Secrets
    from prehole.store import missing_secrets

    values = ask_secrets(profile, recipe, stdin, ask)
    store = open_store()
    secrets = Secrets.generate()
    secrets.values = {**kept, **values}
    slug = store.create(profile, secrets, assign_port=port is None)
    saved = store.load(slug)
    where = local_url(saved) or "any free port"
    far = f"  via {printable(via_host(saved.tunnel.via))}" if saved.tunnel.via else ""
    emit(styled("Added ", (slug, style.AMBER), f"  {where} → ", printable(saved.url), far))
    steps = []
    missing = missing_secrets(saved, store.secrets(slug))
    steps += [f"prehole secret {slug} {key}" for key in missing]
    if saved.oauth and saved.oauth.flow == "browser":
        if recipe.setup_hint:
            note(recipe.setup_hint)
        steps.append(f"prehole login {slug}")
    steps.append(f"prehole exec {slug} -- <command>   (or: prehole up {slug})")
    emit("Next:")
    for step in steps:
        emit(styled("  ", (step, style.TEAL)))

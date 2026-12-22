"""Ready-made starting points for well-known APIs. The only product-specific code."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from prehole.profile import DEFAULT_LOGIN_PORT, Headers, LocalAuth, OAuth, Policy, Profile


@dataclass(frozen=True)
class SecretPrompt:
    """A value to ask the person for."""

    name: str
    label: str
    help_url: str = ""


@dataclass(frozen=True)
class Recipe:
    key: str
    title: str
    blurb: str
    url_hint: str
    setup_hint: str
    icon: str
    url: str = ""  # the backend's address when it is always the same
    secret_prompts: tuple[SecretPrompt, ...] = ()
    needs_oauth: bool = False  # the caller finds (or asks for) the sign-in settings
    tool: str = ""  # what the variables are for, such as "gh CLI"; empty when there is none
    # variables for that tool, as in profile.client: they apply to every profile made from this
    env: Mapping[str, str] = field(default_factory=dict)
    # only for `prehole exec` with the tool itself (the first word of exec_example)
    exec_env: Mapping[str, str] = field(default_factory=dict)
    example: str = ""  # a command for a shell where `env` is set; $NAME is a variable
    exec_example: tuple[str, ...] = ()  # the words after `prehole exec NAME --`
    make: Callable[[str, str], dict] | None = None  # (url, header) -> extra Profile fields

    def build(self, url: str = "", *, oauth: OAuth | None = None, header: str = "") -> Profile:
        """A new profile; `header` is the API key's header name, for the "api-key" recipe."""
        url = (url or self.url).strip()
        if url and "://" not in url:
            url = f"https://{url}"
        if self.key == "prefect":
            url = url.rstrip("/").removesuffix("/api")
        extra = self.make(url, header or "X-API-Key") if self.make else {}
        return Profile(url=url, recipe=self.key, oauth=oauth, **extra)


def _api_key(url: str, header: str) -> dict:
    return {"headers": Headers(set={header: "{secret:api_key}"})}


def _bearer(url: str, header: str) -> dict:
    return {"headers": Headers(set={"Authorization": "Bearer {secret:token}"})}


def _sdk(header: str, value: str) -> Callable[[str, str], dict]:
    """For SDKs that send their API key in `header`: the local key goes where theirs would."""

    def make(url: str, _: str) -> dict:
        return {
            "headers": Headers(set={header: value}),
            "local_auth": LocalAuth(mode="header", header=header),
        }

    return make


def _github(url: str, header: str) -> dict:
    # most of GitHub's tools ask with GraphQL, which is a POST even when it only reads
    make = _sdk("Authorization", "Bearer {secret:token}")
    return {**make(url, header), "policy": Policy(read_only_allow=["GRAPHQL /graphql"])}


# Prefect searches, counts and polls with POST. None of these patterns matches a route that writes.
PREFECT_READS = [
    *(
        f"POST /api/**/{end}"
        for end in (
            "filter",
            "count",
            "paginate",
            "history",
            "lateness",
            "count-task-runs",
            "count-deployments",
            "get_scheduled_flow_runs",
            "dashboard/counts",
            "next-runs",
            "get_runs",
            "concurrency_status",
            "validate",
        )
    ),
    "POST /api/events/count-by/*",
    "WS /api/events/out",
    "WS /api/logs/out",
]


def _prefect(url: str, _: str) -> dict:
    return {
        "local_auth": LocalAuth(websocket_message=True),
        "policy": Policy(read_only_allow=list(PREFECT_READS)),
    }


_MODELS = "from openai import OpenAI; print(OpenAI().models.list())"
_REDIRECT = f"`http://127.0.0.1:{DEFAULT_LOGIN_PORT}/callback`"

RECIPES: dict[str, Recipe] = {
    r.key: r
    for r in (
        Recipe(
            key="custom",
            title="Any API",
            blurb="See and limit what is sent to any API.",
            url_hint="https://api.example.com",
            setup_hint="Nothing to set up. Add headers to the profile if the API needs them.",
            icon="◇",
        ),
        Recipe(
            key="oidc",
            title="OpenID Connect",
            blurb="An API behind single sign-on.",
            url_hint="https://api.example.com",
            setup_hint=(
                "Register a public client (PKCE) with your identity provider, id `prehole`, "
                f"redirect URI {_REDIRECT}."
            ),
            icon="◎",
            needs_oauth=True,
        ),
        Recipe(
            key="api-key",
            title="API key",
            blurb="An API that takes a key in a header.",
            url_hint="https://api.example.com",
            setup_hint="You need the key and the name of the header it goes in.",
            icon="✦",
            secret_prompts=(SecretPrompt("api_key", "API key"),),
            make=_api_key,
        ),
        Recipe(
            key="bearer",
            title="Bearer token",
            blurb="An API that takes a bearer token.",
            url_hint="https://api.example.com",
            setup_hint="Create a token in the service's settings.",
            icon="▸",
            secret_prompts=(SecretPrompt("token", "Token"),),
            make=_bearer,
        ),
        Recipe(
            key="github",
            title="GitHub",
            blurb="The GitHub REST and GraphQL API.",
            url_hint="https://api.github.com",
            url="https://api.github.com",
            setup_hint="Create a fine-grained token with only the access your tools need.",
            icon="◐",
            secret_prompts=(
                SecretPrompt(
                    "token",
                    "Personal access token",
                    "https://github.com/settings/personal-access-tokens",
                ),
            ),
            make=_github,
            tool="gh CLI",
            # gh ignores GITHUB_API_URL, but `gh api` takes a whole URL, and sends this token to it
            env={
                "GITHUB_API_URL": "{url}",
                "GITHUB_TOKEN": "{key}",
                "GH_ENTERPRISE_TOKEN": "{key}",
            },
            # The rest of gh works with prehole as its HTTP proxy, talking to github.localhost.
            # GH_TOKEN beats a token the person already has.
            exec_env={"HTTP_PROXY": "{url}", "GH_HOST": "github.localhost", "GH_TOKEN": "{key}"},
            example='gh api "$GITHUB_API_URL/user"',
            exec_example=("gh", "repo", "view", "cli/cli"),
        ),
        Recipe(
            key="openai",
            title="OpenAI",
            blurb="OpenAI, without handing tools your key.",
            url_hint="https://api.openai.com",
            url="https://api.openai.com",
            setup_hint="Create an API key at platform.openai.com.",
            icon="○",
            secret_prompts=(
                SecretPrompt("api_key", "API key", "https://platform.openai.com/api-keys"),
            ),
            make=_sdk("Authorization", "Bearer {secret:api_key}"),
            # the openai package has no command of its own any more, so: a line of Python
            tool="Python SDK",
            env={"OPENAI_BASE_URL": "{url}/v1", "OPENAI_API_KEY": "{key}"},
            example=f'python -c "{_MODELS}"',
            exec_example=("python", "-c", _MODELS),
        ),
        Recipe(
            key="anthropic",
            title="Anthropic",
            blurb="Anthropic, without handing tools your key.",
            url_hint="https://api.anthropic.com",
            url="https://api.anthropic.com",
            setup_hint="Create an API key in the Anthropic console.",
            icon="✻",
            secret_prompts=(
                SecretPrompt("api_key", "API key", "https://console.anthropic.com/settings/keys"),
            ),
            make=_sdk("x-api-key", "{secret:api_key}"),
            tool="claude CLI",
            env={"ANTHROPIC_BASE_URL": "{url}", "ANTHROPIC_API_KEY": "{key}"},
            example='claude -p "say hi"',
            exec_example=("claude", "-p", "say hi"),
        ),
        Recipe(
            key="prefect",
            title="Prefect",
            blurb="A Prefect server behind single sign-on.",
            url_hint="https://example.com/pipelines",
            setup_hint=(
                "Give the address of the Prefect UI. Your identity provider needs a public "
                f"client, id `prehole`, redirect URI {_REDIRECT}."
            ),
            icon="◆",
            needs_oauth=True,
            make=_prefect,
            tool="prefect CLI",
            env={"PREFECT_API_URL": "{url}/api", "PREFECT_API_AUTH_STRING": "{user}:{password}"},
            example="prefect flow-run ls",
            exec_example=("prefect", "flow-run", "ls"),
        ),
    )
}


def client_templates(profile: Profile) -> tuple[dict[str, str], dict[str, str]]:
    """A profile's tool variables and exec-only ones, placeholders not yet filled in."""
    recipe = RECIPES.get(profile.recipe)
    env = {**(recipe.env if recipe else {}), **profile.client.env}
    # what the person says about a name in `env` also settles it for exec
    exec_env = {
        name: value
        for name, value in (recipe.exec_env if recipe else {}).items()
        if name not in profile.client.env
    }
    exec_env.update(profile.client.exec_env)
    return (
        {name: value for name, value in env.items() if value},
        {name: value for name, value in exec_env.items() if value},
    )


def suggest(url: str) -> str:
    """Guess a recipe key from a URL's host."""
    try:
        host = (urlsplit(url if "://" in url else f"//{url}").hostname or "").lower()
    except ValueError:
        return "custom"
    known = {
        "api.openai.com": "openai",
        "api.anthropic.com": "anthropic",
        "api.github.com": "github",
        "api.prefect.cloud": "bearer",  # Prefect Cloud takes an API key, not single sign-on
    }
    if host in known:
        return known[host]
    return "prefect" if "prefect" in host else "custom"


def kept_from(profile: Profile, program: str) -> tuple[set[str], set[str]]:
    """For `prehole exec`: exec variables not to set for this program, and ones to take away.

    What a recipe's own tool needs, such as HTTP_PROXY, would break other programs. A credential
    of the person's own must not take the place of a local one that is not set.
    """
    mine = {**profile.client.env, **profile.client.exec_env}
    away = {name for name, value in mine.items() if not value}
    recipe = RECIPES.get(profile.recipe)
    if recipe is None or not recipe.exec_env:
        return set(), away
    word = re.split(r"[/\\]", program)[-1].lower()
    if word.removesuffix(".exe") == recipe.exec_example[0]:
        return set(), away
    skipped = {name for name in recipe.exec_env if name not in profile.client.exec_env}
    secret = {n for n in skipped if re.search(r"\{(key|password)\}", recipe.exec_env[n])}
    return skipped, away | (secret - mine.keys())


def needed_sign_in(profile: Profile) -> tuple[str, str] | None:
    """The local sign-in the recipe's variables need and the profile does not ask for.

    As (mode, key header); None when they work as things are.
    """
    recipe = RECIPES.get(profile.recipe)
    mode, header = profile.local_auth.mode, profile.local_auth.header
    if recipe is None or mode == "none":  # a proxy that asks for nothing takes anything
        return None
    env, exec_env = client_templates(profile)
    used = " ".join({**exec_env, **env}.get(name, "") for name in (*recipe.env, *recipe.exec_env))
    if "{key}" in used:
        made = recipe.make(profile.url, "X-API-Key") if recipe.make else {}
        # a tool sends its key in one header only: the one the recipe asks for it in
        wanted = made["local_auth"].header if "local_auth" in made else header
        if mode != "header" or header.lower() != wanted.lower():
            return "header", wanted
    elif ("{user}" in used or "{password}" in used) and mode != "basic":
        return "basic", header
    return None


def missing_reads(profile: Profile) -> list[str]:
    """Reads the recipe lets by in read-only mode, and this perhaps older profile does not."""
    recipe = RECIPES.get(profile.recipe)
    if recipe is None or recipe.make is None:
        return []
    policy = recipe.make(profile.url, "X-API-Key").get("policy", Policy())
    return [rule for rule in policy.read_only_allow if rule not in profile.policy.read_only_allow]

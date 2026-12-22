"""Ready-made starting points for well-known APIs. The only product-specific code."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from prehole.profile import DEFAULT_LOGIN_PORT, Client, Headers, LocalAuth, OAuth, Policy, Profile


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


def _sdk(header: str, value: str, env: dict[str, str]) -> Callable[[str, str], dict]:
    """For SDKs that send their API key in `header`: the local key goes where theirs would."""

    def make(url: str, _: str) -> dict:
        return {
            "headers": Headers(set={header: value}),
            "local_auth": LocalAuth(mode="header", header=header),
            "client": Client(env=dict(env)),
        }

    return make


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
        "client": Client(
            env={"PREFECT_API_URL": "{url}/api", "PREFECT_API_AUTH_STRING": "{user}:{password}"}
        ),
    }


_REDIRECT = f"`http://127.0.0.1:{DEFAULT_LOGIN_PORT}/callback`"

RECIPES: dict[str, Recipe] = {
    r.key: r
    for r in (
        Recipe(
            key="custom",
            title="Any API",
            blurb="Pass requests to any API, and see and limit what is sent.",
            url_hint="https://api.example.com",
            setup_hint="Nothing to set up. Add headers to the profile if the API needs them.",
            icon="◇",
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
            blurb="An API that takes `Authorization: Bearer <token>`.",
            url_hint="https://api.example.com",
            setup_hint="Create a token in the service's settings.",
            icon="▸",
            secret_prompts=(SecretPrompt("token", "Token"),),
            make=_bearer,
        ),
        Recipe(
            key="oidc",
            title="OpenID Connect",
            blurb="An API behind single sign-on (OAuth 2 / OpenID Connect).",
            url_hint="https://api.example.com",
            setup_hint=(
                "Register a public client (PKCE) with your identity provider, id `prehole`, "
                f"redirect URI {_REDIRECT}."
            ),
            icon="◎",
            needs_oauth=True,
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
        ),
        Recipe(
            key="openai",
            title="OpenAI",
            blurb="The OpenAI API, without handing your key to tools.",
            url_hint="https://api.openai.com",
            url="https://api.openai.com",
            setup_hint="Create an API key at platform.openai.com.",
            icon="○",
            secret_prompts=(
                SecretPrompt("api_key", "API key", "https://platform.openai.com/api-keys"),
            ),
            make=_sdk(
                "Authorization",
                "Bearer {secret:api_key}",
                {"OPENAI_BASE_URL": "{url}/v1", "OPENAI_API_KEY": "{key}"},
            ),
        ),
        Recipe(
            key="anthropic",
            title="Anthropic",
            blurb="The Anthropic API, without handing your key to tools.",
            url_hint="https://api.anthropic.com",
            url="https://api.anthropic.com",
            setup_hint="Create an API key in the Anthropic console.",
            icon="✻",
            secret_prompts=(
                SecretPrompt("api_key", "API key", "https://console.anthropic.com/settings/keys"),
            ),
            make=_sdk(
                "x-api-key",
                "{secret:api_key}",
                {"ANTHROPIC_BASE_URL": "{url}", "ANTHROPIC_API_KEY": "{key}"},
            ),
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
            make=_sdk(
                "Authorization",
                "Bearer {secret:token}",
                {"GITHUB_API_URL": "{url}", "GITHUB_TOKEN": "{key}"},
            ),
        ),
    )
}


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

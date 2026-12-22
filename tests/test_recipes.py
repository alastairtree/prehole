import unicodedata

import pytest

from prehole.engine.policy import PolicyEngine
from prehole.profile import OAuth, Profile
from prehole.recipes import PREFECT_READS, RECIPES, client_templates, suggest

KEYS = ["custom", "oidc", "api-key", "bearer", "github", "openai", "anthropic", "prefect"]


def test_all_recipes_present():
    assert list(RECIPES) == KEYS


@pytest.mark.parametrize("key", KEYS)
def test_recipe_builds(key):
    r = RECIPES[key]
    p = r.build(r.url or r.url_hint)
    assert p.recipe == key
    assert len(r.icon) == 1
    assert unicodedata.east_asian_width(r.icon) not in "WF"
    assert "\n" not in r.blurb
    used = " ".join(p.headers.set.values())
    for prompt in r.secret_prompts:
        assert f"{{secret:{prompt.name}}}" in used


@pytest.mark.parametrize(
    "url",
    [
        "https://h.example/pipelines",
        "https://h.example/pipelines/",
        "https://h.example/pipelines/api/",
        "h.example/pipelines/api",
    ],
)
def test_prefect_url_and_settings(url):
    p = RECIPES["prefect"].build(url)
    assert p.url == "https://h.example/pipelines"
    assert p.local_auth.websocket_message
    # the recipe keeps the variables, so a later prehole can add to them
    assert p.client.env == {}
    assert client_templates(p) == (
        {"PREFECT_API_URL": "{url}/api", "PREFECT_API_AUTH_STRING": "{user}:{password}"},
        {},
    )
    assert p.oauth is None
    assert p.policy.read_only_allow == PREFECT_READS
    assert not p.policy.read_only


def test_prefect_reads_never_name_writes():
    for word in ("set_state", "increment", "leases", "{id}/schedule", "create"):
        assert not any(word in rule for rule in PREFECT_READS)


def test_oauth_is_passed_through():
    oauth = OAuth(issuer="https://id.example")
    p = RECIPES["prefect"].build("https://h.example", oauth=oauth)
    assert p.oauth == oauth
    assert p.oauth.client_id == "prehole"


def test_fixed_url_and_header_name():
    assert RECIPES["openai"].build().url == "https://api.openai.com"
    p = RECIPES["api-key"].build("https://x", header="X-Token")
    assert p.headers.set == {"X-Token": "{secret:api_key}"}
    a = RECIPES["anthropic"].build()
    assert (a.local_auth.mode, a.local_auth.header) == ("header", "x-api-key")


@pytest.mark.parametrize(
    ("url", "key"),
    [
        ("https://api.openai.com/v1", "openai"),
        ("api.anthropic.com", "anthropic"),
        ("https://api.github.com", "github"),
        ("https://prefect.corp.example", "prefect"),
        ("https://api.prefect.cloud/api", "bearer"),
        ("https://other.example/prefect", "custom"),
        ("http://[bad", "custom"),
    ],
)
def test_suggest(url, key):
    assert suggest(url) == key


@pytest.mark.parametrize("key", KEYS)
def test_a_recipe_with_a_tool_says_how_to_use_it(key):
    r = RECIPES[key]
    assert bool(r.tool) == bool(r.env) == bool(r.example) == bool(r.exec_example)
    assert bool(r.tool) == (key in ("prefect", "openai", "anthropic", "github"))


def test_github_lets_graphql_queries_by_and_hands_gh_what_it_needs():
    p = RECIPES["github"].build()
    assert p.policy.read_only_allow == ["GRAPHQL /graphql"] and not p.policy.read_only
    PolicyEngine(p.policy)
    env, exec_env = client_templates(p)
    assert list(env) == ["GITHUB_API_URL", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN"]
    # HTTP_PROXY would divert other tools, so it is never set in a person's own shell
    assert exec_env == {"HTTP_PROXY": "{url}", "GH_HOST": "github.localhost", "GH_TOKEN": "{key}"}


def test_the_profile_is_laid_over_the_recipe():
    p = Profile(
        url="https://x",
        recipe="github",
        client={
            "env": {"GITHUB_API_URL": "{url}/v3", "GITHUB_TOKEN": "", "MINE": "1", "GH_TOKEN": ""},
            "exec_env": {"HTTP_PROXY": "", "EXTRA": "{key}"},
        },
    )
    assert client_templates(p) == (
        {"GITHUB_API_URL": "{url}/v3", "GH_ENTERPRISE_TOKEN": "{key}", "MINE": "1"},
        {"GH_HOST": "github.localhost", "EXTRA": "{key}"},
    )
    p.recipe = "made-by-a-newer-prehole"
    assert client_templates(p)[1] == {"EXTRA": "{key}"}

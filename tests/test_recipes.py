import unicodedata

import pytest

from prehole.profile import OAuth
from prehole.recipes import PREFECT_READS, RECIPES, suggest

KEYS = ["custom", "api-key", "bearer", "oidc", "prefect", "openai", "anthropic", "github"]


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
    assert p.client.env == {
        "PREFECT_API_URL": "{url}/api",
        "PREFECT_API_AUTH_STRING": "{user}:{password}",
    }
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

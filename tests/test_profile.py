import pytest
from pydantic import ValidationError

from prehole.profile import SLUG_RE, OAuth, Profile, slugify


@pytest.mark.parametrize(
    ("name", "slug"),
    [("My API (dev)", "my-api-dev"), ("Café", "cafe"), ("!!!", "backend"), ("..x..", "x")],
)
def test_slugify(name, slug):
    assert slugify(name) == slug


def test_long_slug_is_valid():
    assert SLUG_RE.match(slugify("a-" * 100))


def test_name_defaults_to_host_and_url_is_trimmed():
    p = Profile.model_validate({"url": " https://api.example.com/v1/ "})
    assert (p.name, p.url) == ("api.example.com", "https://api.example.com/v1")


@pytest.mark.parametrize(
    "url",
    ["ftp://x", "example.com", "https://u:p@x", "https://x/?a=1", "https://x#f", "https://x:abc"],
)
def test_bad_backend_urls(url):
    with pytest.raises(ValidationError):
        Profile.model_validate({"url": url})


def test_newer_schema_refused():
    with pytest.raises(ValidationError, match="upgrade"):
        Profile.model_validate({"schema": 99, "url": "https://x"})


def test_oauth_needs_endpoints():
    with pytest.raises(ValidationError):
        OAuth()
    assert OAuth(issuer="https://id").redirect_uri == "http://127.0.0.1:7734/callback"


def test_header_line_breaks_refused():
    with pytest.raises(ValidationError):
        Profile.model_validate({"url": "https://x", "headers": {"set": {"A": "b\r\nc"}}})


def test_signing_and_cookies():
    plain = Profile.model_validate({"url": "https://x"})
    signed = Profile.model_validate({"url": "https://x", "headers": {"set": {"A": "{env:B}"}}})
    assert not plain.strips_cookies
    assert signed.strips_cookies


def test_url_is_the_only_required_argument():
    assert Profile(url="https://x").name == "x"


@pytest.mark.parametrize("name", ["CON", "nul", "prn", "aux", "com1", "LPT9", "aux.x"])
def test_slugify_avoids_windows_names(name):
    slug = slugify(name)
    assert slug.split(".")[0].endswith("-api")
    assert SLUG_RE.match(slug)


def test_trailing_newline_is_not_part_of_a_name():
    assert not SLUG_RE.match("abc\n")
    for data in (
        {"local_auth": {"mode": "header", "header": "X-Key\n"}},
        {"headers": {"set": {"X-Key\n": "v"}}},
    ):
        with pytest.raises(ValidationError):
            Profile.model_validate({"url": "https://x", **data})


@pytest.mark.parametrize("value", [float("inf"), float("nan")])
@pytest.mark.parametrize(
    ("section", "field"), [("logging", "max_mb"), ("backend", "connect_timeout")]
)
def test_numbers_must_be_finite(section, field, value):
    with pytest.raises(ValidationError):
        Profile.model_validate({"url": "https://x", section: {field: value}})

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

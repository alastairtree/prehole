import time

import pytest
from pydantic import ValidationError

from prehole.engine.policy import BadPath, PolicyEngine, Rule, clean_path, rule_for
from prehole.profile import Policy


def decide(method, path, headers=None, **policy):
    return PolicyEngine(Policy(**policy)).decide(method, path, headers or {})


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("/", "/"),
        ("/api/x", "/api/x"),
        ("/api//x///y/", "/api/x/y/"),
        ("/api/%64elete", "/api/delete"),
        ("/api/x;jsessionid=1/y;a", "/api/x/y"),
        ("/api/;a/x", "/api/x"),
        ("/a%20b/caf%C3%A9", "/a b/café"),
        ("/100%25", "/100%"),
        ("/a...b/.well-known", "/a...b/.well-known"),
    ],
)
def test_clean_path(raw, clean):
    assert clean_path(raw) == clean


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "*",
        "api",
        "http://evil/x",
        "/a/./b",
        "/a/../b",
        "/a/..",
        "/a/%2e%2e/b",
        "/a/.%2E",
        "/a/%252e%252e/b",
        "/a/..;x/b",
        "/a/%2e%2e%3b/b",
        "/a/．．/b",
        "/a／../b",
        "/a%2Fb",
        "/a%5cb",
        "/a%252Fb",
        "/a%255Cb",
        "/a\\b",
        "/a%00",
        "/a%0d%0a",
        "/a\tb",
        "/a%7f",
        "/a%c0%af",
        "/a%ff",
        "/a\udcff",
        "/a?b",
        "/a#b",
    ],
)
def test_bad_paths(raw):
    with pytest.raises(BadPath):
        clean_path(raw)
    with pytest.raises(BadPath):
        decide("GET", raw)


@pytest.mark.parametrize(
    ("pattern", "path", "matches"),
    [
        ("/a/*", "/a/b", True),
        ("/a/*", "/a/b/", True),
        ("/a/*", "/a", False),
        ("/a/*", "/a/", False),
        ("/a/*", "/a/b/c", False),
        ("/a/**", "/a", True),
        ("/a/**", "/a/", True),
        ("/a/**", "/a/b/c", True),
        ("/a/**", "/ab", False),
        ("/a/**/z", "/a/z", True),
        ("/a/**/z", "/a/b/c/z", True),
        ("/a/**/z", "/abz", False),
        ("**/delete", "/delete", True),
        ("**/delete", "/x/y/delete/", True),
        ("/**", "/", True),
        ("/", "/", True),
        ("/", "/a", False),
        ("/a/", "/a", True),
        ("/a//b", "/a/b", True),
        ("/a?c", "/abc", True),
        ("/a?c", "/a/c", False),
        ("/a*c", "/a/c", False),
        ("/a**c", "/a/x/c", True),
        ("/[x]+", "/[x]+", True),
        ("re:/a/\\d+", "/a/12", True),
        ("re:/a/\\d+", "/a/12/", True),
        ("re:/a/\\d+/", "/a/12", True),
        ("re:/a/\\d+", "/a/12/x", False),
        ("re:/a", "/ab", False),
    ],
)
def test_patterns(pattern, path, matches):
    assert Rule.parse(pattern).matches("GET", path) is matches


def test_methods():
    rule = Rule.parse("post, Delete /a")
    assert rule.matches("delete", "/a")
    assert rule.matches("POST", "/a")
    assert not rule.matches("GET", "/a")
    assert Rule.parse("/a").matches("PROPFIND", "/a")


@pytest.mark.parametrize(
    "text",
    ["", "DELETE", "DELTE /a", "GET a", "api/**", "re:(", "GET re:[", "GET,, /a", "/" + "a" * 1000],
)
def test_bad_rules(text):
    with pytest.raises(ValueError, match="rule"):
        Rule.parse(text)


def test_profile_rejects_bad_rules():
    for field in ("allow", "deny", "read_only_allow"):
        with pytest.raises(ValidationError):
            Policy.model_validate({field: ["DELTE /a"]})
    policy = Policy()
    with pytest.raises(ValidationError):
        policy.deny = ["re:("]


@pytest.mark.parametrize(
    "path",
    [
        "/api/admin/users",
        "/API/Admin/users",
        "//api///admin//users",
        "/api/admin/users/",
        "/api/admin",
        "/api/admin/",
        "/api;x/admin;y=1/users",
        "/api/;/admin",
        "/api/%61dmin/users",
        "/api/%2561dmin/users",
        "/api/ａｄｍｉｎ/users",
        "/api／admin/users",
        "/api/admin%3Bx",
        "/api/x/;/../y",
    ],
)
def test_deny_is_hard_to_dodge(path):
    try:
        assert not decide("delete", path, deny=["DELETE /api/admin/**"]).allowed
    except BadPath:
        assert ".." in path


def test_deny_unicode_composition_and_regex():
    assert not decide("GET", "/cafe%CC%81", deny=["/café"]).allowed
    assert not decide("GET", "/caf%C3%A9", deny=["/cafe\u0301"]).allowed
    assert not decide("GET", "/ADMIN/1/", deny=[r"re:/admin/\d+"]).allowed
    assert not decide("GET", "/a;b", deny=["/a;b"]).allowed


def test_order():
    policy = {"deny": ["/a/no"], "allow": ["/a/**"], "read_only": True}
    assert decide("GET", "/a/yes", **policy).rule == "/a/**"
    assert decide("GET", "/a/no", **policy).rule == "/a/no"
    assert decide("POST", "/a/yes", **policy).rule == "read_only"
    assert not decide("GET", "/b", **policy).allowed
    assert decide("POST", "/anything").allowed


def test_allow_is_case_sensitive():
    assert not decide("GET", "/A", allow=["/a"]).allowed


def test_read_only():
    policy = {"read_only": True, "read_only_allow": ["POST /api/*/filter"]}
    for method in ("GET", "head", "OPTIONS"):
        assert decide(method, "/x", **policy).allowed
    assert decide("POST", "/api/flows/filter/", **policy).allowed
    assert not decide("POST", "/api/flows", **policy).allowed
    assert not decide("WS", "/x", **policy).allowed
    assert decide("WS", "/x", read_only=True, read_only_allow=["WS /x"]).allowed


def test_connect_and_trace():
    assert not decide("CONNECT", "/").allowed
    assert not decide("trace", "/").allowed


@pytest.mark.parametrize("name", ["X-HTTP-Method-Override", "x-method-override", "X-Http-Method"])
def test_override_headers(name):
    for policy in ({"read_only": True}, {"deny": ["/z"]}, {"allow": ["/**"]}):
        assert not decide("GET", "/a", {name: "DELETE"}, **policy).allowed
        assert decide("GET", "/a", {name: "get"}, **policy).allowed
    assert decide("GET", "/a", {name: "DELETE"}).allowed


def test_many_stars_do_not_backtrack():
    rules = [Rule.parse("/" + "**a" * 100 + "b"), Rule.parse("/**" * 100 + "/b")]
    rules.append(Rule.parse("/" + "*a" * 100 + "b"))
    path = "/" + "a/" * 1000 + "a" * 2000
    started = time.perf_counter()
    assert not any(rule.matches("GET", path) for rule in rules)
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize(
    ("raw", "rule"),
    [
        ("/", "GET /"),
        ("/api/flows/123/", "GET /api/flows/*"),
        ("/api/r/0f8fad5b-d9cb-469f-a165-70867728950e/x", "GET /api/r/*/x"),
        ("/blobs/deadbeefdeadbeef01", "GET /blobs/*"),
        ("/v1/facade/accede", "GET /v1/facade/accede"),
        ("/a%20", "GET /a?"),
    ],
)
def test_rule_for(raw, rule):
    assert rule_for("get", raw) == rule
    assert Rule.parse(rule).matches("GET", clean_path(raw))


def test_a_rule_for_get_covers_head():
    engine = PolicyEngine(Policy(deny=["GET /secret"]))
    assert not engine.decide("HEAD", "/secret", {}).allowed
    engine = PolicyEngine(Policy(allow=["GET /open"]))
    assert engine.decide("HEAD", "/open", {}).allowed
    assert not Rule.parse("HEAD /x").matches("GET", "/x")


@pytest.mark.parametrize(
    "name", ["X_HTTP_Method_Override", "x_method-override", "X-Original-URL", "X_Rewrite_Url"]
)
def test_headers_that_reroute_are_refused_in_any_spelling(name):
    for policy in ({"read_only": True}, {"deny": ["/z"]}):
        assert not decide("GET", "/a", {name: "DELETE"}, **policy).allowed
    assert decide("GET", "/a", {name: "DELETE"}).allowed


def test_a_get_deny_covers_websockets_but_a_get_allow_does_not():
    assert not decide("WS", "/a", deny=["GET /a"]).allowed
    assert not decide("WS", "/a", allow=["GET /a"]).allowed
    assert decide("WS", "/a", allow=["WS /a"]).allowed

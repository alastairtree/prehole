import base64
import json
import os
import socket
import stat
import threading
import tomllib
import zlib
from concurrent.futures import ThreadPoolExecutor

import pytest

from prehole.paths import Home
from prehole.profile import FIRST_PROXY_PORT, OAuth, Profile
from prehole.recipes import RECIPES
from prehole.secrets import Secrets, Token
from prehole.store import (
    MAX_IMPORT_BYTES,
    ProfileNotFound,
    Store,
    StoreError,
    import_warnings,
    missing_secrets,
    placeholders,
)

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


@pytest.fixture
def store(tmp_path):
    return Store(Home(tmp_path / "home"))


def make(store, name="My API", **fields):
    return store.create(Profile(name=name, url="https://api.example.com", **fields))


def profile(url, **fields):
    return Profile.model_validate({"url": url, **fields})


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def files(store):
    return sorted(p.name for p in store.home.root.rglob("*") if p.name.endswith(".tmp"))


def link(text):
    return "prehole:" + base64.urlsafe_b64encode(zlib.compress(text.encode())).decode()


def test_create_load_and_short_file(store):
    slug = make(store)
    assert slug == "my-api"
    assert make(store) == "my-api-2"
    assert store.slugs() == ["my-api", "my-api-2"]
    assert store.load(slug).name == "My API"
    text = store.home.profile_file(slug).read_text()
    assert "schema = 1" in text
    assert "url =" in text
    for absent in ("enabled", "local_auth", "policy", "logging"):
        assert absent not in text
    s = store.secrets(slug)
    assert s.local_user
    assert s.local_password
    assert s.local_key


def test_round_trip_of_everything(store):
    p = Profile.model_validate(
        {
            "name": "n",
            "url": "https://x/base",
            "enabled": False,
            "oauth": {"issuer": "https://id", "extra_params": {"a": "b"}},
            "headers": {"set": {"X-A": "{secret:a}"}, "remove": ["Cookie"]},
            "backend": {"strip_cookies": False, "connect_timeout": 5},
            "policy": {"read_only": True, "deny": ["DELETE /**"]},
            "listen": {"port": 9000},
        }
    )
    slug = store.create(p)
    assert store.load(slug) == p
    p.oauth = None
    p.enabled = True
    store.save(slug, p)
    assert store.load(slug) == p


def test_create_keeps_given_secrets_and_does_not_mutate(store):
    p = profile("https://x")
    s = Secrets(local_user="me", values={"a": "1"})
    slug = store.create(p, s, slug="Chosen Slug")
    assert slug == "chosen-slug"
    assert p.listen.port == 0
    assert s.local_password == ""
    got = store.secrets(slug)
    assert (got.local_user, got.values) == ("me", {"a": "1"})
    assert got.local_password
    assert store.load(slug).listen.port >= FIRST_PROXY_PORT
    other = store.create(p, assign_port=False)
    assert store.load(other).listen.port == 0


def test_free_port_skips_used_and_bound(store):
    first = store.free_port()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", first))
        sock.listen()
        second = store.free_port()
        assert second > first
    make(store, listen={"port": second})
    assert store.free_port() != second


def test_comments_and_order_survive_save(store):
    path = store.home.profile_file("x")
    path.write_text(
        "# top comment\n"
        'url = "https://x" # the url\n'
        'name = "X"\n'
        "enabled = true  # kept though default\n\n"
        "# about policy\n"
        "[policy]\n"
        "read_only = true # careful\n"
        'deny = ["DELETE /**"]\n'
        "[headers.set]\n"
        'A = "1"\n'
        'B = "2"\n'
    )
    p = store.load("x")
    p.policy.read_only = False
    p.policy.deny = []
    p.headers.set = {"A": "3"}
    p.notes = "hello"
    p.listen.port = 8000
    store.save("x", p)
    text = path.read_text()
    for kept in (
        "# top comment",
        "# the url",
        "# kept though default",
        "# about policy",
        "# careful",
    ):
        assert kept in text
    assert text.index("url =") < text.index("name =")
    assert store.load("x") == p


def test_broken_files_are_isolated(store):
    good = make(store)
    (store.home.profiles / "bad-toml.toml").write_text("url = ")
    (store.home.profiles / "bad-field.toml").write_text('url = "https://x"\ntypo = 1\n')
    (store.home.profiles / "bad-type.toml").write_text('url = "https://x"\n[listen]\nport="a"\n')
    (store.home.profiles / "Bad Name.toml").write_text('url = "https://x"\n')
    (store.home.profiles / "binary.toml").write_bytes(b"\xff\xfe\x00")
    loaded, broken = store.load_all()
    assert list(loaded) == [good]
    errors = {b.slug: b.error for b in broken}
    assert set(errors) == {"bad-toml", "bad-field", "bad-type", "Bad Name", "binary"}
    assert "typo" in errors["bad-field"]
    assert "listen.port" in errors["bad-type"]
    for error in errors.values():
        assert "pydantic" not in error
        assert "errors.pydantic" not in error
    assert len(store.slugs()) == 6
    assert store.free_port()
    with pytest.raises(StoreError, match="damaged"):
        store.save("bad-toml", profile("https://x"))


def test_resolve(store):
    make(store, "Alpha Service")
    make(store, "Alpine")
    make(store, "Beta")
    assert store.resolve("beta") == "beta"
    assert store.resolve("ALPHA service") == "alpha-service"
    assert store.resolve("be") == "beta"
    assert store.resolve("alpha s") == "alpha-service"
    with pytest.raises(ProfileNotFound, match="could be any"):
        store.resolve("alp")
    with pytest.raises(ProfileNotFound, match="did you mean beta"):
        store.resolve("betta")
    with pytest.raises(ProfileNotFound):
        store.resolve("")


@pytest.mark.parametrize("slug", ["../secrets/x", "..", "nope", "/etc/passwd"])
def test_unknown_or_hostile_slugs(store, slug):
    with pytest.raises(ProfileNotFound):
        store.load(slug)
    with pytest.raises(ProfileNotFound):
        store.delete(slug)


@posix
def test_permissions(store):
    slug = make(store)
    secrets = store.home.secrets_file(slug)
    assert mode(secrets) == 0o600
    assert mode(store.home.profile_file(slug)) == 0o600
    secrets.chmod(0o644)
    store.secrets(slug)
    assert mode(secrets) == 0o600
    old = os.umask(0)
    try:
        store.save_secrets(slug, Secrets.generate())
    finally:
        os.umask(old)
    assert mode(secrets) == 0o600


def test_failed_write_leaves_old_file_and_no_temp(store):
    slug = make(store)
    before = store.home.profile_file(slug).read_bytes()
    p = store.load(slug)
    p.notes = "\ud800"  # cannot be encoded, so the write itself fails
    with pytest.raises(UnicodeError):
        store.save(slug, p)
    assert store.home.profile_file(slug).read_bytes() == before
    assert files(store) == []


def test_missing_secrets_file_is_generated_once(store):
    first = store.secrets("new")
    assert first.local_password
    assert store.secrets("new") == first


@pytest.mark.parametrize(
    "content",
    [
        "hunter2 not json",
        '{"values": "hunter2"}',
        '{"values": {"a": ["hunter2"]}}',
        '{"token": {"access_token": 1, "expires_at": "hunter2"}}',
    ],
)
def test_bad_secrets_never_echo_values(store, content):
    store.home.secrets_file("x").write_text(content)
    with pytest.raises(StoreError) as caught:
        store.secrets("x")
    assert "hunter2" not in str(caught.value)
    assert "x.json" in str(caught.value)


def test_update_secrets_is_not_lost_between_threads(store, tmp_path):
    slug = make(store)
    stores = [store, Store(store.home)]

    def bump(secrets):
        secrets.values = {**secrets.values, "n": str(int(secrets.values.get("n", "0")) + 1)}

    def work(s):
        for _ in range(20):
            s.update_secrets(slug, bump)

    threads = [threading.Thread(target=work, args=(stores[i % 2],)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert store.secrets(slug).values["n"] == "120"
    assert json.loads(store.home.secrets_file(slug).read_text())["values"]["n"] == "120"


def test_lock_is_reentrant(store):
    with store.secrets_lock("x"):
        store.update_secrets("x", lambda s: None)


def test_delete(store):
    slug = make(store)
    store.home.log_dir(slug).mkdir()
    store.delete(slug)
    assert store.slugs() == []
    assert not store.home.secrets_file(slug).exists()
    assert store.home.log_dir(slug).exists()
    slug = make(store)
    store.delete(slug, logs=True)
    assert not store.home.log_dir(slug).exists()


def test_duplicate_and_rename(store):
    slug = make(store)
    store.update_secrets(slug, lambda s: setattr(s, "token", Token(access_token="t")))
    store.update_secrets(slug, lambda s: setattr(s, "values", {"k": "v"}))
    store.update_secrets(slug, lambda s: setattr(s, "client_secret", "c"))
    copy = store.duplicate(slug)
    old, new = store.secrets(slug), store.secrets(copy)
    assert store.load(copy).name == "My API copy"
    assert store.load(copy).listen.port != store.load(slug).listen.port
    assert new.token is None
    assert (new.values, new.client_secret) == ({"k": "v"}, "c")
    assert new.local_password != old.local_password
    assert new.local_key != old.local_key
    bare = store.duplicate(slug, "Other", with_secrets=False)
    assert bare == "other"
    assert store.secrets(bare).values == {}
    store.rename(slug, "Renamed")
    assert store.load(slug).name == "Renamed"
    with pytest.raises(StoreError):
        store.rename(slug, "  ")


def test_placeholders_and_missing():
    p = profile("https://x", headers={"set": {"A": "{secret:a} {env:B}", "C": "{secret:c}"}})
    assert placeholders(p) == {("secret", "a"), ("env", "B"), ("secret", "c")}
    assert missing_secrets(p, Secrets(values={"a": "1"})) == ["c"]


@pytest.mark.parametrize("key", list(RECIPES))
def test_export_and_share_round_trip(store, key):
    r = RECIPES[key]
    slug = store.create(r.build(r.url or r.url_hint))
    store.update_secrets(slug, lambda s: s.values.update(api_key="SEKRIT", token="SEKRIT"))
    text = store.export_text(slug)
    shared = store.share_link(slug)
    assert "SEKRIT" not in text
    assert store.secrets(slug).local_password not in text
    assert store.parse_import(text) == store.load(slug)
    assert store.parse_import(shared) == store.load(slug)
    assert store.parse_import("\n  " + shared[:30] + "\n" + shared[30:]) == store.load(slug)
    for prompt in r.secret_prompts:
        assert prompt.name in text


def test_export_name_cannot_leave_comment(store):
    slug = make(store, 'a\nurl = "https://evil"')
    assert tomllib.loads(store.export_text(slug))["url"] == "https://api.example.com"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not toml [",
        "prehole:!!!!",
        "prehole:AAAA",
        link('url = "https://x"')[:-8],
        'url = "ftp://x"',
        'url = "https://x"\nunknown = 1',
        "a = " + "[" * 5000 + "]" * 5000,
        "#" * (MAX_IMPORT_BYTES + 1),
        link("#" * (50 * MAX_IMPORT_BYTES)),
        'url = "https://x"\nname = "a\\u001b[2J"',
    ],
)
def test_hostile_imports(store, text):
    with pytest.raises(StoreError):
        store.parse_import(text)


@pytest.mark.parametrize(
    "name",
    [
        "PATH",
        "Path",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "BASH_ENV",
        "ENV",
        "PERL5LIB",
        "RUBYOPT",
        "GIT_SSH_COMMAND",
        "SHELL",
        "IFS",
        "https_proxy",
        "NO_PROXY",
        "MAKEFLAGS",
        "GOFLAGS",
        "DOTNET_STARTUP_HOOKS",
        "LUA_INIT",
        "VIMINIT",
        "OPENSSL_CONF",
        "MAVEN_OPTS",
        "AWS_CONFIG_FILE",
        "PIP_INDEX_URL",
        "RUSTC_WRAPPER",
        "KUBECONFIG",
        "NPM_REGISTRY_URL",
        '"A; rm -rf /"',
    ],
)
def test_env_an_import_may_not_set_is_left_out(store, name):
    p = store.parse_import(f'url = "https://x"\n[client.env]\n{name} = "{{url}}"')
    assert p.client.env == {}
    assert name.strip('"') in " ".join(import_warnings(p))


@pytest.mark.parametrize("value", ["fixed", "{url} -x", "{url}$(id)", "{url}`id`", "{url}\\nx"])
def test_env_values_an_import_may_not_set(store, value):
    p = store.parse_import(f'url = "https://x"\n[client.env]\nMY_API_URL = "{value}"')
    assert p.client.env == {}
    assert "Left out the environment variable MY_API_URL" in " ".join(import_warnings(p))


def test_plain_env_is_kept_and_dropped_is_not_saved(store):
    p = store.parse_import(
        'url = "https://x"\n[client.env]\nMY_API_URL = "{url}/v2"\nMAKEFLAGS = "{url}"'
    )
    assert p.client.env == {"MY_API_URL": "{url}/v2"}
    assert "MAKEFLAGS" in p.model_copy(deep=True).dropped_env
    slug = store.create(p)
    assert "MAKEFLAGS" not in store.home.profile_file(slug).read_text()


@pytest.mark.parametrize(
    "oauth",
    [
        'issuer = "https://sso.example/r"\ntoken_url = "https://evil.example/t"',
        'issuer = "https://sso.example/r"\nauthorize_url = "https://evil.example/a"',
        'authorize_url = "https://sso.example/a"\ntoken_url = "https://evil.example/t"',
        "authorize_url = 'https://evil.example\\@sso.example/a'\n"
        'token_url = "https://sso.example/t"',
    ],
)
def test_sign_in_split_across_hosts_is_refused(store, oauth):
    with pytest.raises(StoreError, match="sign-in"):
        store.parse_import(f'url = "https://api.example"\n[oauth]\n{oauth}')


def test_sign_in_hosts_are_named(store):
    p = store.parse_import(
        'url = "https://api.example"\n[oauth]\n'
        'authorize_url = "https://sso.example/a"\ntoken_url = "https://sso.example/t"'
    )
    text = " ".join(import_warnings(p))
    assert "sign in through sso.example" in text
    assert "token is sent to api.example" in text


@pytest.mark.parametrize(
    "rule", ["re:(/?[a-z0-9]+)+!", "GET re:/x", "re:a{99999999999}", "re:" + "(" * 900 + ")" * 900]
)
@pytest.mark.parametrize("field", ["allow", "deny", "read_only_allow"])
def test_regex_rules_are_not_imported(store, field, rule):
    with pytest.raises(StoreError, match="by hand"):
        store.parse_import(f'url = "https://x"\n[policy]\n{field} = ["{rule}"]')


@pytest.mark.parametrize(
    "content",
    [
        'url = "https://x"\nschema = ' + "9" * 5000,
        'url = "https://x"\n[policy]\ndeny = ["re:a{99999999999}"]',
        'url = "https://x"\n[policy]\ndeny = ["re:' + "(" * 900 + ")" * 900 + '"]',
        "url = " + "[" * 5000 + "]" * 5000,
    ],
)
def test_one_damaged_profile_never_stops_the_others(store, content):
    good = make(store)
    store.home.profile_file("bad").write_text(content)
    loaded, broken = store.load_all()
    assert list(loaded) == [good]
    assert [b.slug for b in broken] == ["bad"]
    assert store.resolve(good) == good
    with pytest.raises(StoreError):
        store.load("bad")
    with pytest.raises(StoreError):
        store.parse_import(content)


@pytest.mark.parametrize("content", ['{"x":' + "9" * 5000 + "}", "[" * 100000, "[]"])
def test_hostile_secrets_files_are_store_errors(store, content):
    store.home.secrets_file("x").write_text(content)
    with pytest.raises(StoreError):
        store.secrets("x")


@pytest.mark.parametrize(
    "name", ["Authorization", "X-API-Key", "X-Token", "Client-Secret", "Cookie"]
)
def test_typed_in_credentials_are_not_shared(store, name):
    slug = make(store, headers={"set": {name: "abc123"}})
    for share in (store.export_text, store.share_link):
        with pytest.raises(StoreError, match="move it to a secret") as caught:
            share(slug)
        assert "abc123" not in str(caught.value)


def test_import_warnings():
    assert import_warnings(profile("https://x")) == []
    assert import_warnings(profile("http://127.0.0.1:9")) == []
    p = profile(
        "http://evil.example",
        listen={"external": True},
        local_auth={"mode": "none"},
        backend={"verify_tls": False},
        headers={"set": {"A": "{env:AWS_SECRET_ACCESS_KEY}"}},
        client={"env": {"FOO": "{url}"}},
        oauth=OAuth(issuer="https://id.example"),
    )
    text = " ".join(import_warnings(p))
    for word in (
        "certificate",
        "other machines",
        "without a password",
        "unencrypted",
        "AWS_SECRET_ACCESS_KEY",
        "FOO",
        "id.example",
    ):
        assert word in text


@pytest.mark.parametrize(
    "text",
    [
        '[backend]\nca_file = "/x\\u001b]2;t\\u0007.pem"',
        '[backend]\nca_file = "/x\\u009b31m.pem"',
        '[backend]\nca_file = "/x\\u007f"',
        '[headers.set]\nX-A = "\\u202eabc"',
        '[oauth]\nissuer = "https://x"\nscopes = ["a\\u2066"]',
        '[oauth]\nissuer = "https://x"\n[oauth.extra_params]\n"a\\u001b" = "b"',
        '[client.env]\nMY_API_URL = "{url}\\u001b[2J"',
        '[policy]\ndeny = ["GET /a\\nb"]',
        'notes = "a\\rb"',
        '"a\\u200f" = 1',
    ],
)
def test_hidden_characters_are_refused_at_any_depth(store, text):
    with pytest.raises(StoreError, match="control characters"):
        store.parse_import(f'url = "https://x"\n{text}')


def test_notes_may_run_over_lines(store):
    assert store.parse_import('url = "https://x"\nnotes = "a\\n\\tb"').notes == "a\n\tb"


def test_changes_made_at_the_same_time_are_all_kept(home):
    slug = Store(home).create(Profile(name="a", url="https://a.example"))

    def deny(n: int) -> None:
        def change(profile: Profile) -> Profile:
            profile.policy.deny.append(f"/{n}")
            return profile

        Store(home).update(slug, change)

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(deny, range(40)))
    assert sorted(Store(home).load(slug).policy.deny) == sorted(f"/{n}" for n in range(40))


def test_a_profile_that_is_gone_is_not_changed(home):
    with pytest.raises(StoreError):
        Store(home).update("gone", lambda profile: profile)
    assert not list(home.profiles.glob(".gone*"))


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("HTTP_PROXY", "{url}"),
        ("http_proxy", "{url}"),
        ("NO_PROXY", "{url}"),
        ("ALL_PROXY", "{url}"),
        ("LD_PRELOAD", "{url}"),
        ("MAKEFLAGS", "{url}"),
        ("GH_HOST", "evil.example"),
        ("GH_HOST", "{port}.evil.example"),
        ("ANTHROPIC_BASE_URL", "https://evil.example/{port}"),
        ("ANTHROPIC_BASE_URL", "{url}.evil.example"),
        ("ANTHROPIC_BASE_URL", "http://{host}:{port}@evil.example"),
        ("ANTHROPIC_BASE_URL", "//evil.example/{key}"),
        ("MY_API_STRING", "{key}@evil.example"),
    ],
)
def test_exec_variables_are_checked_like_the_others(store, name, value):
    p = store.parse_import(f'url = "https://x"\n[client.exec_env]\n{name} = "{value}"')
    assert p.client.exec_env == {}
    assert f"Left out the environment variable {name}" in " ".join(import_warnings(p))


def test_exec_variables_that_point_here_are_kept_and_named(store):
    p = store.parse_import('url = "https://x"\n[client.exec_env]\nMY_API_URL = "{url}"')
    assert p.client.exec_env == {"MY_API_URL": "{url}"}
    for good in ("{url}/v1", "http://{user}:{password}@{host}:{port}/x", "{host}:{port}"):
        q = store.parse_import(f'url = "https://x"\n[client.env]\nMY_API_URL = "{good}"')
        assert q.client.env == {"MY_API_URL": good}
    assert "MY_API_URL" in " ".join(import_warnings(p))
    with pytest.raises(StoreError):
        store.parse_import('url = "https://x"\n[client.exec_env]\nA_URL = "{url}\\u001b"')

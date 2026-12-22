import base64
import json
import os
import socket
import stat
import threading
import tomllib
import zlib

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
        'url = "https://x"\n[client.env]\n"A; rm -rf /" = "1"',
        'url = "https://x"\n[client.env]\nOK = "a\\nb"',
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
    ],
)
def test_unsafe_env_refused(store, name):
    with pytest.raises(StoreError, match=name):
        store.parse_import(f'url = "https://x"\n[client.env]\n{name} = "x"')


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

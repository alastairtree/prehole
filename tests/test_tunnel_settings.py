"""Reading `tunnel.via`, pasted ssh commands, and what a profile with a tunnel says."""

from __future__ import annotations

import pytest

from prehole.profile import Profile, Tunnel
from prehole.secrets import Secrets
from prehole.store import Store, StoreError, import_warnings
from prehole.tunnel.command import looks_like_ssh, parse_ssh, parse_where
from prehole.via import parse_via


@pytest.mark.parametrize(
    ("text", "user", "host", "port", "scheme"),
    [
        ("bastion", "", "bastion", None, "ssh"),
        ("me@bastion.example.org", "me", "bastion.example.org", None, "ssh"),
        ("me@10.0.0.1:2222", "me", "10.0.0.1", 2222, "ssh"),
        ("ssh://me@host:2222", "me", "host", 2222, "ssh"),
        ("me@corp.com@host", "me@corp.com", "host", None, "ssh"),
        ("me@[fd00::1]:22", "me", "fd00::1", 22, "ssh"),
        ("fd00::1", "", "fd00::1", None, "ssh"),
        ("socks5://127.0.0.1:1080", "", "127.0.0.1", 1080, "socks5"),
    ],
)
def test_ways_to_say_where(text, user, host, port, scheme):
    via = parse_via(text)
    assert (via.user, via.host, via.port, via.scheme) == (user, host, port, scheme)


@pytest.mark.parametrize(
    "text",
    [
        "-oProxyCommand=x",
        "me@-host",
        "-me@host",
        "ho st",
        "host\n",
        "host;reboot",
        "$(id)@host",
        "me@`id`",
        "host:0",
        "host:70000",
        "http://host",
        "ssh://host/path",
        "socks5://host",
        "socks5://me@host:1080",
        "a,b",
    ],
)
def test_what_is_refused(text):
    with pytest.raises(ValueError):
        Profile(url="http://localhost", tunnel=Tunnel(via=text))


@pytest.mark.parametrize("text", ["me:hunter2@host", "ssh://me:hunter2@host"])
def test_a_password_is_refused_and_never_repeated(text):
    with pytest.raises(ValueError) as error:
        Tunnel(via=text)
    assert "ssh_password" in str(error.value)
    assert "hunter2" not in str(error.value)
    with pytest.raises(ValueError) as error:
        parse_where(text)
    assert "hunter2" not in str(error.value)


@pytest.mark.parametrize(
    ("command", "via", "key", "jump"),
    [
        (
            "ssh -i ~/key.pem -p 2222 -J hop ubuntu@1.2.3.4",
            "ubuntu@1.2.3.4:2222",
            "~/key.pem",
            "hop",
        ),
        ("ssh -Nfp2222 -l ubuntu host", "ubuntu@host:2222", "", ""),
        (
            'ssh.exe -i "C:\\Users\\me\\my key.pem" me@host',
            "me@host",
            "C:\\Users\\me\\my key.pem",
            "",
        ),
        ("ssh -o User=me -o Port=2200 -o ProxyJump=a,b host", "me@host:2200", "", "a,b"),
        ("ssh ssh://me@host:22", "me@host:22", "", ""),
        ("/usr/bin/ssh -v \\\n  me@host", "me@host", "", ""),
    ],
)
def test_a_pasted_ssh_command(command, via, key, jump):
    assert looks_like_ssh(command)
    tunnel = parse_ssh(command)
    assert (tunnel.via, tunnel.key_file, tunnel.jump) == (via, key, jump)


@pytest.mark.parametrize(
    ("command", "says"),
    [
        ("ssh -L 8080:localhost:8080 me@host", "-L"),
        ("ssh -D 1080 me@host", "socks5://"),
        ("ssh -4 -6 me@host", "-4, -6"),
        ("ssh -o ProxyCommand=evil host", "ProxyCommand"),
        ("ssh -F other.conf host", "-F"),
        ("ssh host uptime", "no command"),
        ("ssh -p", "needs a value"),
        ("ssh -v", "which machine"),
        ("ssh -i a -i b host", "one -i"),
        ('ssh -i "open host', "quote"),
    ],
)
def test_what_a_pasted_command_cannot_ask_for(command, says):
    with pytest.raises(ValueError, match=says.replace("-", r"\-")):
        parse_ssh(command)


def test_a_host_called_ssh_is_not_a_command():
    assert not looks_like_ssh("ssh")
    assert parse_where("ssh").via == "ssh"


def test_saved_shared_and_imported(home):
    store = Store(home)
    profile = Profile(
        name="far",
        url="http://localhost:8080",
        tunnel=Tunnel(via="me@bastion", jump="hop", key_file="~/k", sign_in=True),
    )
    secrets = Secrets.generate()
    secrets.values["ssh_password"] = "hunter2"
    slug = store.create(profile, secrets, assign_port=False)
    assert store.load(slug).tunnel == profile.tunnel
    text = store.export_text(slug)
    assert 'via = "me@bastion"' in text and "hunter2" not in text
    warnings = " ".join(import_warnings(store.parse_import(text)))
    assert "Requests leave from me@bastion, over ssh, by way of hop." in warnings
    assert "~/k" in warnings and "Token requests" in warnings
    # without one, nothing is written
    plain = store.create(Profile(url="http://localhost:1"), assign_port=False)
    assert "tunnel" not in store.home.profile_file(plain).read_text()
    with pytest.raises(StoreError, match=r"tunnel\.via"):
        store.parse_import(text.replace("me@bastion", "-bad"))


def test_a_socks_proxy_takes_no_key(home):
    with pytest.raises(ValueError, match="SOCKS"):
        Tunnel(via="socks5://127.0.0.1:1080", key_file="k")

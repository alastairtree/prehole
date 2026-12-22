"""The tunnel's screens: questions, where it stands, its settings and the wizard's question."""

from __future__ import annotations

import asyncio
import time
import webbrowser

import asyncssh
import pytest
from fake_ssh import FakeSsh
from textual.containers import VerticalScroll
from textual.widgets import Button, Input, Static

from prehole.engine.server import ProxyState
from prehole.profile import LocalAuth, OAuth, Profile, Tunnel
from prehole.secrets import Secrets
from prehole.store import Store
from prehole.tui.app import PreholeApp
from prehole.tui.dialogs import Info, SignIn
from prehole.tui.dig import Dig
from prehole.tui.lane import Lane
from prehole.tui.settings import Field, SettingsTab
from prehole.tui.toggle import Toggle
from prehole.tui.traffic import note_of
from prehole.tui.tunnel import Ask, TunnelPanel, through
from prehole.tui.tunnel import far as far_end
from prehole.tui.wizard import Wizard
from prehole.tunnel import Kind, Question, TunnelState
from prehole.tunnel.base import Tunnel as BaseTunnel

FAR = "only-there.internal"  # a name only the ssh server can look up


@pytest.fixture(autouse=True)
def person(tmp_path, monkeypatch):
    """A home folder of its own: no real ssh config, keys or agent; and quick retries."""
    folder = tmp_path / "person"
    (folder / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    monkeypatch.setenv("PREHOLE_MOTION", "0")
    monkeypatch.setattr(webbrowser, "open", lambda url: True)
    monkeypatch.setattr(BaseTunnel, "backoff", (0.05, 0.1))
    monkeypatch.setattr(BaseTunnel, "min_gap", 0.02)
    monkeypatch.setattr(BaseTunnel, "look", 0.05)
    # no waiting before a question, or before it takes an answer: the tests that are about
    # those two set them
    monkeypatch.setattr("prehole.tui.tunnel.QUIET", 0.0)
    monkeypatch.setattr(Ask, "GRACE", 0.0)
    return folder


@pytest.fixture
def store(home):
    return Store(home)


@pytest.fixture
async def ssh():
    server = await FakeSsh(password="hunter2").start()
    server.names[FAR] = "127.0.0.1"
    yield server
    await server.stop()


def far(backend) -> str:
    return backend.url.replace("127.0.0.1", FAR)


def add(store, ssh, backend, *, known: bool = False, password: str = "", **fields) -> str:
    if known:
        (store.home.root).mkdir(parents=True, exist_ok=True)
        (store.home.root / "known_hosts").write_text(ssh.known_line)
    fields.setdefault("tunnel", Tunnel(via=f"me@127.0.0.1:{ssh.port}"))
    profile = Profile(name="Reports", url=far(backend), local_auth=LocalAuth(mode="none"), **fields)
    secrets = Secrets.generate()
    if password:
        secrets.values["ssh_password"] = password
    return store.create(profile, secrets)


async def until(pilot, condition, timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        await pilot.pause(0.05)


def asking(app, kind: str = "") -> bool:
    screen = app.screen
    return (
        isinstance(screen, Ask)
        and screen.is_mounted
        and bool(screen.query("Button, Input"))
        and screen.focused is not None  # the last thing it does when it opens
        and (not kind or screen.question.kind == kind)
    )


def words(widget) -> str:
    return " ".join(str(s.render()) for s in widget.query(Static))


def state(app, slug: str) -> TunnelState | None:
    status = app.supervisor.proxies[slug].tunnel_status()
    return status and status.state


def third(app) -> str:
    return str(app.screen.query_one("#third").render())


async def test_an_unknown_host_is_asked_about_and_no_is_the_default(store, ssh, backend):
    slug = add(store, ssh, backend, password="hunter2")
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: asking(app, "host_key"))
        said = words(app.screen) + str(app.screen.query_one(".dialog").border_title)
        assert "Reports sends its requests from me@127.0.0.1" in said
        assert "SHA256:" in said
        assert "ssh-keygen -lf" in said
        assert app.focused is app.screen.query_one("#no", Button)

        await pilot.press("enter")  # the default: not now
        await until(pilot, lambda: state(app, slug) is TunnelState.NEEDS_YOU)
        await until(pilot, lambda: "press T" in third(app))
        assert not (store.home.root / "known_hosts").exists()
        assert app.screen.query_one(Lane).hop == "127.0.0.1"

        await pilot.press("T")
        await until(pilot, lambda: asking(app, "host_key"))
        app.screen.query_one("#yes", Button).press()
        await until(pilot, lambda: state(app, slug) is TunnelState.OPEN)
        assert (store.home.root / "known_hosts").read_text().startswith("[127.0.0.1]")
        await until(pilot, lambda: app.screen.query_one(Lane).far is TunnelState.OPEN)
        assert "press T" not in third(app)


async def test_a_password_is_hidden_kept_if_asked_and_asked_once(store, ssh, backend):
    slug = add(store, ssh, backend)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: asking(app, "host_key"))
        app.screen.query_one("#yes", Button).press()
        await until(pilot, lambda: asking(app, "password"))
        assert app.screen.query_one("#answer", Input).password
        await pilot.press("escape")
        await until(pilot, lambda: state(app, slug) is TunnelState.NEEDS_YOU)
        # accepting the host key must not count as a person having mended something
        await pilot.pause(0.3)
        assert not isinstance(app.screen, Ask)
        assert state(app, slug) is TunnelState.NEEDS_YOU

        await pilot.press("T")
        await until(pilot, lambda: asking(app, "password"))
        app.screen.query_one(Toggle).set(True)
        await pilot.press(*"hunter2")
        assert "hunter2" not in app.export_screenshot()
        await pilot.press("enter")
        await until(pilot, lambda: state(app, slug) is TunnelState.OPEN)
        assert store.secrets(slug).values["ssh_password"] == "hunter2"


async def test_the_question_goes_with_the_tunnel(store, ssh, backend):
    slug = add(store, ssh, backend, known=True)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: asking(app, "password"))
        await app.supervisor.disable(slug)
        await until(pilot, lambda: not isinstance(app.screen, Ask))
        assert app.supervisor.proxies[slug].state is ProxyState.STOPPED


async def test_signing_in_asks_through_the_apps_own_tunnels(store, ssh, backend):
    oauth = OAuth(flow="client_credentials", token_url=f"{far(backend)}/token", client_id="prehole")
    tunnel = Tunnel(via=f"me@127.0.0.1:{ssh.port}", sign_in=True)
    slug = add(store, ssh, backend, oauth=oauth, tunnel=tunnel, enabled=False)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: slug in app.supervisor.proxies)
        app.push_screen(SignIn(slug))
        await until(pilot, lambda: asking(app, "host_key"))


async def test_a_pasted_ssh_command_fills_the_settings_and_can_be_tested(
    store, ssh, backend, person
):
    key = asyncssh.generate_private_key("ssh-ed25519")
    key.write_private_key(str(person / "key.pem"))
    slug = add(store, ssh, backend, known=True, password="hunter2", tunnel=Tunnel())
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: slug in app.supervisor.proxies)
        app.dig(slug, "settings")
        await until(pilot, lambda: isinstance(app.screen, Dig) and app.screen.focused is not None)
        tab = app.screen.query_one(SettingsTab)
        fields = {f.setting.path: f for f in tab.query(Field)}
        panel = tab.query_one(TunnelPanel)
        assert "leave from this machine" in words(panel)

        box = fields["tunnel.via"].query_one(Input)
        box.focus()
        box.value = f"ssh -i {person / 'key.pem'} -p {ssh.port} me@127.0.0.1"
        await pilot.press("enter")
        await until(pilot, lambda: store.load(slug).tunnel.via == f"me@127.0.0.1:{ssh.port}")
        assert store.load(slug).tunnel.key_file == str(person / "key.pem")
        await until(pilot, lambda: box.value == f"me@127.0.0.1:{ssh.port}")
        await until(
            pilot, lambda: fields["tunnel.key_file"].query_one(Input).value.endswith("key.pem")
        )

        await until(pilot, lambda: state(app, slug) is TunnelState.OPEN)
        panel.query_one("#test", Button).press()
        await until(pilot, lambda: "the backend answers from there" in words(panel))
        assert (FAR, int(backend.url.rpartition(":")[2])) in ssh.requested


async def test_a_request_the_tunnel_failed_says_so(store, ssh, backend, client):
    slug = add(store, ssh, backend, known=True, password="hunter2")
    # long enough to sign in on a slow machine: a password that went unanswered is not sent again
    store.update(slug, lambda p: p.model_copy(update={"backend": p.backend.model_copy(
        update={"connect_timeout": 3})}))  # fmt: skip
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: state(app, slug) is TunnelState.OPEN)
        proxy = app.supervisor.proxies[slug]
        await ssh.stop()
        await until(pilot, lambda: state(app, slug) is TunnelState.BROKEN)
        async with client.get(proxy.url + "/x") as response:
            assert response.status == 502
        await until(pilot, lambda: "retrying" in third(app))
        app.dig(slug)
        await until(pilot, lambda: isinstance(app.screen, Dig) and app.screen.focused is not None)
        exchange = list(proxy.history)[-1]
        assert note_of(exchange)[0].startswith("tunnel down:")


async def test_the_wizard_offers_another_machine_and_goes_through_it(store, ssh, backend):
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        app.new_proxy()
        await until(pilot, lambda: isinstance(app.screen, Wizard) and app.screen.query("#find"))
        app.screen.query_one("#find", Input).value = far(backend)
        await pilot.press("enter")
        await until(pilot, lambda: "another machine" in str(app.screen.query_one("#help").render()))

        await pilot.press("tab")
        app.screen.query_one("#via", Input).value = f"ssh -p {ssh.port} me@127.0.0.1"
        await pilot.press("enter")
        await until(pilot, lambda: asking(app, "host_key"))
        assert "This new proxy" in words(app.screen)
        app.screen.query_one("#yes", Button).press()
        await until(pilot, lambda: asking(app, "password"))
        await pilot.press(*"hunter2", "enter")
        await until(
            pilot, lambda: "through 127.0.0.1" in str(app.screen.query_one("#probe").render())
        )

        await pilot.press("enter")  # on from "where"
        await until(pilot, lambda: app.screen.query_one("#leash").has_focus)
        await pilot.press("enter")
        await until(pilot, lambda: app.screen.query_one("#name").has_focus)
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Dig))
        profile = next(iter(store.load_all()[0].values()))
        assert profile.tunnel.via == f"me@127.0.0.1:{ssh.port}"
        slug = app.screen.slug
        # the proxy takes over the tunnel the wizard opened, and asks nothing again
        await until(pilot, lambda: state(app, slug) is TunnelState.OPEN)
        assert ssh.logins == 1


@pytest.mark.parametrize("width", [8, 14, 30, 60])
async def test_the_far_end_fits_in_any_lane(width, home):
    lane = Lane(motion=False)
    lane.set_hop("a-rather-long-host-name.example.org", TunnelState.OPEN)
    glyphs, _ = lane._mouth(width)
    assert len(glyphs) < width


# -- a question and everything else that happens on the screen


def stack(app) -> list[str]:
    return [type(screen).__name__ for screen in app.screen_stack[1:]]


async def test_going_elsewhere_answers_the_question_not_now(store, ssh, backend):
    slug = add(store, ssh, backend, known=True)
    other = store.create(Profile(name="Other", url=backend.url))
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: asking(app, "password"))
        app.dig(other)  # as the command palette does
        await until(pilot, lambda: stack(app) == ["Surface", "Dig"])
        await until(pilot, lambda: state(app, slug) is TunnelState.NEEDS_YOU)
        await app.supervisor.disable(slug)  # the tunnel goes: nothing of it is left behind
        await pilot.press("escape")
        await until(pilot, lambda: stack(app) == ["Surface"])
        await pilot.press("n")
        await until(pilot, lambda: stack(app) == ["Surface", "Wizard"])


async def test_a_question_waits_for_the_typing_to_stop(store, ssh, backend, monkeypatch):
    monkeypatch.setattr("prehole.tui.tunnel.QUIET", 60.0)
    slug = add(store, ssh, backend, known=True, enabled=False)
    other = store.create(Profile(name="Other", url=backend.url))
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        await until(pilot, lambda: other in app.supervisor.proxies)
        app.dig(other, "settings")
        await until(pilot, lambda: isinstance(app.screen, Dig) and app.screen.focused is not None)
        box = app.screen.query_one(SettingsTab).query(Field).first().query_one(Input)
        box.focus()
        box.value = ""
        await pilot.press("m", "y")
        await app.supervisor.enable(slug)
        await until(pilot, lambda: "waiting for you" in app.supervisor.proxies[slug].
                    tunnel_status().detail)  # fmt: skip
        await pilot.press(*"-text")
        assert box.value == "my-text"
        assert not isinstance(app.screen, Ask)
        await pilot.press("enter")  # done with the field: now it can be asked
        await until(pilot, lambda: asking(app, "password"))
        assert app.screen.query_one("#answer", Input).value == ""


async def test_an_enter_as_the_question_opens_is_not_an_answer(store, ssh, backend, monkeypatch):
    monkeypatch.setattr(Ask, "GRACE", 60.0)
    add(store, ssh, backend, known=True)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: asking(app, "password"))
        await pilot.press("x", "enter")
        await pilot.pause()
        assert asking(app, "password")
        assert not ssh.passwords_seen


async def test_a_long_question_keeps_its_lines_and_the_box_in_sight(store):
    menu = "Duo two-factor login\n" + "\n".join(f" {n}. a device" for n in range(1, 30))
    question = Question(
        Kind.PROMPT, "me@server", f"{menu}\nPasscode or option:", can_remember=True,
        wrong=True, remembered=True,
    )  # fmt: skip
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        app.push_screen(Ask(question, "Reports"))
        await until(pilot, lambda: asking(app))
        await pilot.pause()
        said = app.screen.query_one("#said", VerticalScroll)
        assert "\n 1. a device" in str(said.query_one(Static).render())
        assert said.scroll_offset.y == said.max_scroll_y > 0
        box = app.screen.query_one("#answer", Input)
        assert box.region.height == 3
        assert box.region.bottom <= app.size.height
        assert app.screen.query_one(Toggle).value
        assert "not accepted" in words(app.screen)


async def test_the_host_key_dialog_is_used_as_confirm_is(store, ssh, backend):
    add(store, ssh, backend)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: asking(app, "host_key"))
        assert "esc not now" in words(app.screen)
        await pilot.press("right")
        assert app.focused is app.screen.query_one("#yes", Button)
        await pilot.press("left")
        assert app.focused is app.screen.query_one("#no", Button)


# -- why it did not work, where it did not work


def shown(app) -> str:
    """The words on the screen, lines joined, so that wrapped ones can be found."""
    strips = app.screen._compositor.render_strips()
    lines = ("".join(part.text for part in strip).strip(" │╭╮╰╯") for strip in strips)
    return "".join(lines).replace(" ", "")


def changed_key(store, ssh) -> None:
    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().split()
    store.home.root.mkdir(parents=True, exist_ok=True)
    line = f"[127.0.0.1]:{ssh.port} {other[0]} {other[1]}\n"
    (store.home.root / "known_hosts").write_text(line)


async def test_the_whole_reason_is_on_the_card_and_in_the_dig(store, ssh, backend):
    slug = add(store, ssh, backend)
    changed_key(store, ssh)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: state(app, slug) is TunnelState.NEEDS_YOU)
        # the end of the sentence, which used to be cut off
        await until(pilot, lambda: "listeningin" in shown(app))
        await pilot.press("T")  # nothing to ask: all of it, in a box
        await until(pilot, lambda: isinstance(app.screen, Info) and "Putthatright" in shown(app))
        assert "listeningin" in shown(app)
        await pilot.press("escape")
        app.dig(slug)
        await until(pilot, lambda: isinstance(app.screen, Dig))
        await until(pilot, lambda: "listeningin" in shown(app))


async def test_t_while_connecting_says_so(store, backend):
    hangs = asyncio.Event()

    async def say_nothing(reader, writer):
        await hangs.wait()
        writer.close()

    server = await asyncio.start_server(say_nothing, "127.0.0.1", 0)
    via = f"me@127.0.0.1:{server.sockets[0].getsockname()[1]}"
    slug = store.create(Profile(name="Slow", url=backend.url, tunnel=Tunnel(via=via)))
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: state(app, slug) is TunnelState.CONNECTING)
        await until(pilot, lambda: bool(app.screen.query("ProxyCard")))
        await pilot.press("T")
        await until(pilot, lambda: any("still connecting" in n.message for n in app._notifications))
        assert not any("again" in n.message for n in app._notifications)
    hangs.set()
    server.close()


async def wizard_at(app, pilot, url: str, via: str) -> Wizard:
    await pilot.pause()
    app.new_proxy()
    await until(pilot, lambda: isinstance(app.screen, Wizard) and app.screen.query("#find"))
    screen = app.screen
    screen.query_one("#find", Input).value = url
    await pilot.press("enter", "tab")
    screen.query_one("#via", Input).value = via
    await pilot.press("enter")
    return screen


def probe_line(screen) -> str:
    return str(screen.query_one("#probe").render())


async def test_the_wizard_says_what_the_far_side_said(store, ssh, backend):
    ssh.forward = False
    (store.home.root).mkdir(parents=True, exist_ok=True)
    (store.home.root / "known_hosts").write_text(ssh.known_line)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        screen = await wizard_at(app, pilot, far(backend), f"me@127.0.0.1:{ssh.port}")
        await until(pilot, lambda: asking(app, "password"))
        await pilot.press(*"hunter2", "enter")
        await until(pilot, lambda: "does not allow forwarding" in probe_line(screen))
        assert "nothing answers" not in probe_line(screen)
        await until(pilot, lambda: "AllowTcpForwarding" in shown(app))


async def test_the_wizard_notices_a_tunnel_that_opens_by_itself(store, ssh, backend):
    port = ssh.port
    (store.home.root).mkdir(parents=True, exist_ok=True)
    (store.home.root / "known_hosts").write_text(ssh.known_line)
    await ssh.stop()
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        screen = await wizard_at(app, pilot, far(backend), f"me@127.0.0.1:{port}")
        await until(pilot, lambda: "retrying" in probe_line(screen))
        assert "tries again" in str(screen.query_one("#help").render())
        await ssh.start()
        await until(pilot, lambda: asking(app, "password"))
        await pilot.press(*"hunter2", "enter")
        await until(pilot, lambda: "through 127.0.0.1" in probe_line(screen))


def test_a_socks_tunnel_is_not_called_a_machine():
    assert far_end("socks5://127.0.0.1:1080") == "socks:1080"
    assert through("socks5://127.0.0.1:1080") == "through the tunnel at 127.0.0.1:1080"
    assert through("me@bastion") == "through bastion"


async def test_the_wizard_names_a_socks_proxy_after_its_backend(store, backend):
    async def socks(reader, writer):
        try:
            _, count = await reader.readexactly(2)
            await reader.readexactly(count)
            writer.write(b"\x05\x00")
            await reader.readexactly(4)
            name = await reader.readexactly((await reader.readexactly(1))[0])
            port = int.from_bytes(await reader.readexactly(2), "big")
            there, out = await asyncio.open_connection("127.0.0.1", port)
            assert name == b"localhost"
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()
            return
        writer.write(b"\x05\x00\x00\x01" + bytes(6))

        async def pipe(source, sink):
            while data := await source.read(65536):
                sink.write(data)
            sink.close()

        await asyncio.gather(pipe(reader, out), pipe(there, writer), return_exceptions=True)

    server = await asyncio.start_server(socks, "127.0.0.1", 0)
    at = f"127.0.0.1:{server.sockets[0].getsockname()[1]}"
    url = backend.url.replace("127.0.0.1", "localhost")
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        screen = await wizard_at(app, pilot, url, f"socks5://{at}")
        await until(pilot, lambda: f"through the tunnel at {at}" in probe_line(screen))
        help_line = str(screen.query_one("#help").render())
        assert f"Requests go through the tunnel at {at}" in help_line
        assert "that machine" not in help_line
        await pilot.press("enter")
        await until(pilot, lambda: screen.query_one("#leash").has_focus)
        await pilot.press("enter")
        await until(pilot, lambda: screen.query_one("#name").has_focus)
        assert screen.query_one("#name", Input).value == "localhost"
    server.close()


# -- the settings


async def settings_of(app, pilot, slug: str) -> dict[str, Field]:
    await until(pilot, lambda: slug in app.supervisor.proxies)
    app.dig(slug, "settings")
    await until(pilot, lambda: isinstance(app.screen, Dig) and app.screen.focused is not None)
    return {f.setting.path: f for f in app.screen.query(Field)}


async def put(pilot, field: Field, value: str) -> None:
    box = field.query_one(Input)
    box.focus()
    box.value = value
    await pilot.press("enter")


async def test_a_new_command_replaces_the_rows_and_a_name_only_the_name(store, ssh, backend):
    before = Tunnel(via="me@old", key_file="/keys/old", jump="gate")
    slug = add(store, ssh, backend, tunnel=before, enabled=False)
    app = PreholeApp(store)
    async with app.run_test(size=(120, 36)) as pilot:
        fields = await settings_of(app, pilot, slug)
        await put(pilot, fields["tunnel.via"], "me@new")
        await until(pilot, lambda: store.load(slug).tunnel.via == "me@new")
        assert (store.load(slug).tunnel.key_file, store.load(slug).tunnel.jump) == (
            "/keys/old",
            "gate",
        )
        await put(pilot, fields["tunnel.via"], "ssh me@other")
        await until(pilot, lambda: store.load(slug).tunnel.via == "me@other")
        assert (store.load(slug).tunnel.key_file, store.load(slug).tunnel.jump) == ("", "")


async def test_an_earlier_saved_does_not_take_away_why_the_next_was_not(store, ssh, backend):
    slug = add(store, ssh, backend, enabled=False)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        field = (await settings_of(app, pilot, slug))["tunnel.via"]
        await put(pilot, field, "me@new")
        await until(pilot, lambda: field.fading is not None)
        fading = field.fading
        await put(pilot, field, "me:pw@new")
        await until(pilot, lambda: field.problem)
        await until(pilot, lambda: fading._task is None or fading._task.done())
        # and it is in sight, above the line at the bottom
        where = app.screen.query_one("#where")
        await until(pilot, lambda: field.region.bottom <= where.region.y)


async def test_the_wizard_shows_a_long_reason_whole(store, ssh, backend):
    changed_key(store, ssh)
    app = PreholeApp(store)
    async with app.run_test(size=(80, 24)) as pilot:
        screen = await wizard_at(app, pilot, far(backend), f"me@127.0.0.1:{ssh.port}")
        await until(pilot, lambda: "host key" in probe_line(screen))
        await until(pilot, lambda: "listeningin" in shown(app))
        assert "triesagain" in shown(app)

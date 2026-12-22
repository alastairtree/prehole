"""The ssh connection itself. This is the only module that loads asyncssh.

What the person's `~/.ssh/config` says is honoured: names, users, ports, keys, the agent, jump
hosts, known_hosts files and algorithms. asyncssh runs a `ProxyCommand` and evaluates
`Match exec` from that file, as ssh does; neither can come from a profile. Nothing is ever
forwarded to the server (no agent, no X11), and no shell or command is asked of it.
"""

from __future__ import annotations

import asyncio
import contextlib
import getpass
import os
import re
import socket
import ssl
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import asyncssh

from prehole.via import Via, parse_jumps

from . import hostkeys, refusals
from .base import Connection, Factory, Link, LinkLost, NeedsPerson, Tunnel, attach
from .errors import TunnelError, clean, clean_block
from .questions import Answer, Kind, Need, Question
from .transport import ChannelTransport

_KEEPALIVE = 15  # seconds; three missed and the connection is given up
_TRIES = 3  # passwords a person may type, as ssh allows
_DEFAULT_KEYS = ("id_ed25519", "id_ed25519_sk", "id_ecdsa", "id_ecdsa_sk", "id_rsa")
_MAX_JUMPS = 8
_PASSWORD, _PASSPHRASE = "ssh_password", "ssh_passphrase"
_OWNER = "ssh_password_for"  # kept beside the password: whose it is
_CUTS = 2  # times a server may hang up on a key before a person is asked
_TOUCH = "touch"  # waiting for the agent, which may be waiting for a person
# only this, as the first thing asked, is taken for the account's password: "One-time password",
# "New password" and the rest are shown as the server words them, and never kept
_PASSWORD_PROMPT = re.compile(
    r"\s*(\(\S+\) )?(\S+'s )?password( for (?!\S*(one-?time|otp|token|code))\S+)?\s*:?\s*\Z",
    re.IGNORECASE,
)


class Holders(Protocol):
    """What the tunnel needs from those who use it."""

    async def ask(self, question: Question) -> Answer | None: ...

    @property
    def can_ask(self) -> bool: ...

    def secrets(self) -> Mapping[str, str]: ...

    def save(self, name: str, value: str) -> None: ...

    @property
    def host_keys(self) -> asyncio.Lock: ...


@dataclass
class Hop:
    """One ssh server on the way, as the config resolves it."""

    via: Via
    host: str
    port: int
    user: str
    alias: str | None
    identities: list[Path]
    identities_only: bool
    agent_path: str | None  # "": the usual place on Windows, nowhere elsewhere
    ciphers_chosen: bool  # by the person, in their config
    host_keys_chosen: bool
    kex_chosen: bool
    known_hosts: list[Path]
    jump: str = ""

    @property
    def destination(self) -> str:
        """Who is signed in to, and where: what a password belongs to."""
        return f"{self.user}@{self.host}:{self.port}"

    @property
    def label(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.user}@{host}" + (f":{self.port}" if self.port != 22 else "")

    @property
    def name(self) -> str:
        """What the person typed, and where the config takes it, when those differ."""
        if self.via.host.lower() == self.host.lower():
            return self.label
        return f"{self.via.label} ({self.label})"


async def resolve(via: Via, root: Path) -> Hop:
    """What `~/.ssh/config` makes of one machine. It is read in a thread."""
    options: dict[str, Any] = {
        "config": (),  # ~/.ssh/config, which construct() leaves out unless asked
        "host": via.host,
        "client_keys": None,
        "gss_host": None,
    }
    if via.port:
        options["port"] = via.port
    if via.user:
        options["username"] = via.user
    found = await asyncssh.SSHClientConnectionOptions.construct(**options)
    if found.config.has_match_final():  # as connecting does, a second pass for `Match final`
        await asyncio.to_thread(
            found.update, host=found.orig_host, reload=True, canonical=False, final=True
        )
    config = found.config
    named = config.get("IdentityFile")
    identities = [Path(str(p)).expanduser() for p in named or [] if str(p).lower() != "none"]
    agent = str(config.get("IdentityAgent") or "")
    if agent in ("", "SSH_AUTH_SOCK"):
        agent = os.environ.get("SSH_AUTH_SOCK", "")
    elif agent.startswith("$"):
        agent = os.environ.get(agent[1:], "")
    identities_only = bool(config.get("IdentitiesOnly"))
    if not identities:  # as ssh, IdentitiesOnly or not
        identities = [Path("~/.ssh", name).expanduser() for name in _DEFAULT_KEYS]
    return Hop(
        via=via,
        host=found.host,
        port=found.port,
        user=found.username,
        alias=found.host_key_alias,
        identities=identities,
        identities_only=identities_only,
        ciphers_chosen=config.get("Ciphers") is not None,
        host_keys_chosen=config.get("HostKeyAlgorithms") is not None,
        kex_chosen=config.get("KexAlgorithms") is not None,
        agent_path=None if agent.lower() == "none" else agent and str(Path(agent).expanduser()),
        known_hosts=hostkeys.files(
            config.get("UserKnownHostsFile"), config.get("GlobalKnownHostsFile"), root
        ),
        jump=found.tunnel if isinstance(found.tunnel, str) else "",
    )


@dataclass
class _Attempt:
    """What happened while signing in to one server."""

    password_sent: bool = False  # a stored or remembered one
    secret_sent: bool = False  # anything that could count against the account
    coded: bool = False  # a person's answer to another question went too
    tries: int = 0
    need: Need = Need.NOTHING  # what was wanted and nobody gave
    waiting: Need | str | None = None  # what a person was being waited for, if the line drops
    offered: Any = None  # the server's host key
    offered_ca: bool = False
    keys_offered: bool = False
    passwords: list[str] = field(default_factory=list, repr=False)  # those sent
    kept: str = field(default="", repr=False)  # the saved password, when that was sent
    withheld: str = ""  # why the saved password was not
    to_save: dict[str, str] = field(default_factory=dict, repr=False)
    typed: dict[tuple[str, str], str] = field(default_factory=dict, repr=False)


@dataclass
class _Keys:
    """What can be offered to one server."""

    ready: list[Any] = field(default_factory=list)
    encrypted: list[Path] = field(default_factory=list)
    agent: Any = None

    def close(self) -> None:
        if self.agent is not None:
            self.agent.close()


class _Client(asyncssh.SSHClient):
    """Answers the server's questions for one attempt at one hop."""

    def __init__(
        self,
        tunnel: SshTunnel,
        hop: Hop,
        attempt: _Attempt,
        target: bool,
        keys: _Keys,
        limit: Any,
    ):
        self.tunnel = tunnel
        self.hop = hop
        self.attempt = attempt
        self.target = target  # the saved password is for this one only
        self.limit = limit
        self.refused = tunnel.refusals.get(hop.destination)
        self._ready = list(keys.ready)
        self._encrypted = list(keys.encrypted)
        self._prompts = 0  # asked so far in this keyboard-interactive exchange
        self._question: asyncio.Future | None = None
        self._wrong = False
        if keys.agent is not None:
            self._watch_agent(keys.agent)

    # -- the host's key: recorded here, judged after

    def validate_host_public_key(self, host: str, addr: str, port: int, key: Any) -> bool:
        self.attempt.offered = key
        return False

    def validate_host_ca_key(self, host: str, addr: str, port: int, key: Any) -> bool:
        self.attempt.offered_ca = True
        return False

    def connection_lost(self, exc: Exception | None) -> None:
        # a question nobody can use the answer to must not stay on the screen
        if self._question is not None:
            self._question.cancel()

    # -- waiting for a person

    def _hold(self) -> None:
        """Stop the time limit: a person takes as long as they take."""
        with contextlib.suppress(RuntimeError):  # the attempt is over
            self.limit.reschedule(None)

    def _resume(self) -> None:
        with contextlib.suppress(RuntimeError):
            loop = asyncio.get_running_loop()
            self.limit.reschedule(loop.time() + self.tunnel.connect_timeout)

    def _watch_agent(self, agent: Any) -> None:
        """An agent may be waiting for a touch or a yes: that is no network fault."""
        sign = agent.sign

        async def patient(*args: Any) -> Any:
            self.attempt.waiting = _TOUCH
            self._hold()
            late = asyncio.get_running_loop().call_later(
                1, self.tunnel.note, "waiting for your ssh agent: touch your key, or allow it"
            )
            try:
                result = await sign(*args)
            except Exception:
                self.attempt.waiting = None
                raise
            finally:
                late.cancel()
                self._resume()
            self.attempt.waiting = None
            return result

        agent.sign = patient

    async def _ask(self, question: Question) -> Answer | None:
        holders = self.tunnel.holders
        if not holders.can_ask:
            return None
        self._hold()
        self.tunnel.note(f"waiting for you: {clean(question.text)}")
        # left set if the server hangs up before there is an answer
        self.attempt.waiting = Need(question.kind.value)
        self._question = asyncio.ensure_future(holders.ask(question))
        try:
            answer = await self._question
        finally:
            self.tunnel.note("")
            self._resume()
        self.attempt.waiting = None
        return answer

    # -- keys: the key file, the agent, the other files, then the ones that need a passphrase

    async def _unlock(self, path: Path) -> list[Any]:
        """Decrypt a key with the stored passphrase, or one asked for."""
        passphrase = self.tunnel.passphrase()
        wrong = False
        for _ in range(_TRIES + 1):
            if passphrase:
                try:  # the key derivation is slow on purpose
                    keys = await asyncio.to_thread(asyncssh.load_keypairs, path, passphrase)
                    return [k for k in keys if not self.refused.key(k.public_data)]
                except (asyncssh.KeyImportError, asyncssh.KeyEncryptionError, ValueError):
                    wrong = True
                    self.tunnel.typed.pop(("", _PASSPHRASE), None)
                    self.attempt.to_save.pop(_PASSPHRASE, None)
            answer = await self._ask(
                Question(
                    Kind.PASSPHRASE,
                    self.hop.name,
                    f"Passphrase of {path}",
                    wrong=wrong,
                    can_remember=True,
                    remembered=self.tunnel.remembered.get(("", Kind.PASSPHRASE), False),
                )
            )
            if answer is None or not answer.value:
                break
            passphrase = answer.value
            self.tunnel.remembered["", Kind.PASSPHRASE] = answer.remember
            self.attempt.typed["", _PASSPHRASE] = passphrase
            self.attempt.to_save.pop(_PASSPHRASE, None)
            if answer.remember:
                self.attempt.to_save[_PASSPHRASE] = passphrase
        self.attempt.need = self.attempt.need or Need.PASSPHRASE
        return []

    async def public_key_auth_requested(self) -> Any:
        while not self._ready and self._encrypted:
            self._ready = await self._unlock(self._encrypted.pop(0))
        if not self._ready:
            return None
        self.attempt.keys_offered = True
        return self._ready.pop(0)

    # -- passwords and one-time codes

    def _send(self, password: str) -> str:
        self.attempt.password_sent = self.attempt.secret_sent = True
        self.attempt.passwords.append(password)
        return password

    async def password_auth_requested(self) -> str | None:
        attempt = self.attempt
        if not attempt.password_sent:
            kept, attempt.withheld = self.tunnel.saved_password(self.hop, self.target)
            if kept:
                attempt.kept = kept
                return self._send(kept)
        if attempt.tries >= _TRIES:
            return None
        why = f" ({attempt.withheld})" if attempt.withheld else ""
        answer = await self._ask(
            Question(
                Kind.PASSWORD,
                self.hop.name,
                f"Password of {self.hop.name}{why}",
                wrong=attempt.secret_sent,
                can_remember=self.target,
                remembered=self.tunnel.remembered.get((self.hop.destination, Kind.PASSWORD), False),
            )
        )
        if answer is None or not answer.value:
            if not attempt.secret_sent:
                attempt.need = Need.PASSWORD
            attempt.tries = _TRIES
            return None
        attempt.tries += 1
        self.tunnel.remembered[self.hop.destination, Kind.PASSWORD] = answer.remember
        attempt.typed[self.hop.destination, _PASSWORD] = answer.value
        attempt.to_save.pop(_PASSWORD, None)  # only the answer that works is kept
        if self.target and answer.remember:
            attempt.to_save[_PASSWORD] = answer.value
        return self._send(answer.value)

    def kbdint_auth_requested(self) -> str | None:
        self._prompts = 0
        self._wrong = self.attempt.coded  # asked all over again: the last answer was not it
        return "" if self.attempt.tries < _TRIES else None

    async def kbdint_challenge_received(
        self, name: str, instructions: str, lang: str, prompts: Any
    ) -> list[str] | None:
        if not prompts:
            return []
        first, self._prompts = self._prompts == 0, self._prompts + len(prompts)
        alone = first and len(prompts) == 1 and not prompts[0][1]
        if alone and _PASSWORD_PROMPT.match(prompts[0][0]):
            password = await self.password_auth_requested()
            return None if password is None else [password]
        if self.attempt.tries >= _TRIES:
            return None
        self.attempt.tries += 1
        answers = []
        for prompt, echo in prompts:
            words = "\n".join(filter(None, [clean_block(instructions), clean_block(prompt)]))
            answer = await self._ask(
                Question(
                    Kind.PROMPT,
                    self.hop.name,
                    words or "Answer",
                    echo=bool(echo),
                    wrong=self._wrong,
                )
            )
            if answer is None:
                self.attempt.need = Need.PROMPT
                self.attempt.tries = _TRIES
                return None
            answers.append(answer.value)
        self.attempt.secret_sent = self.attempt.coded = True
        return answers


class SshLink(Link):
    """The chain of connections, the last one to the machine that requests leave from."""

    def __init__(self, hops: list[Any], host: str) -> None:
        self.connections = hops
        self.host = host
        self._connection = hops[-1]
        self._doubting: asyncio.Task | None = None

    @property
    def lost(self) -> bool:
        return self._connection.is_closed()

    async def open(
        self,
        host: str,
        port: int,
        factory: Factory,
        context: ssl.SSLContext | None,
        server_hostname: str | None,
    ) -> Connection:
        opening = asyncio.ensure_future(
            self._connection.create_connection(ChannelTransport, host, port, encoding=None)
        )
        try:
            _, transport = await asyncio.shield(opening)
        except asyncio.CancelledError:
            # the far side may still say yes: then close what nobody is waiting for
            opening.add_done_callback(_abandon)
            raise
        except asyncssh.ChannelOpenError as error:
            if self.lost or "connection closed" in str(error.reason).lower():
                raise LinkLost from None
            why = clean(error.reason).removeprefix("open failed: ") or "it was refused"
            if error.code == asyncssh.OPEN_ADMINISTRATIVELY_PROHIBITED:
                why = f"it does not allow forwarding there ({why}): see AllowTcpForwarding"
            raise TunnelError(
                f"{self.host} cannot connect to {host}:{port}: {why}", "backend_unreachable"
            ) from None
        except (asyncssh.Error, OSError) as error:
            if self.lost:
                raise LinkLost from None
            why = f"{self.host} could not open a connection: {clean(error)}"
            raise TunnelError(why) from None
        return await attach(transport, factory, context, server_hostname)

    def doubt(self) -> None:
        async def find_out() -> None:
            if await self.ping(5) is None:
                self.connections[0].abort()  # watch() sees it, and a new one is made

        if self._doubting is None or self._doubting.done():
            self._doubting = asyncio.create_task(find_out())

    async def ping(self, wait: float = 10) -> float | None:
        """A round trip in milliseconds, or None when the server does not answer."""
        started = time.monotonic()
        try:
            async with asyncio.timeout(wait):
                # what a keep-alive sends; asyncssh has no public call for it
                await self._connection._make_global_request(b"keepalive@openssh.com")
        except (TimeoutError, asyncssh.Error, OSError):
            return None
        return (time.monotonic() - started) * 1000

    async def watch(self, tick: float = 5.0, asleep: float = 15.0) -> None:
        closed = asyncio.ensure_future(self._connection.wait_closed())
        try:
            while True:
                before = time.time()
                done, _ = await asyncio.wait([closed], timeout=tick)
                if done:
                    return
                # time that passed while this machine slept: ask at once instead of
                # waiting for three keep-alives to go unanswered
                if time.time() - before > tick + asleep and await self.ping(5) is None:
                    return
        finally:
            closed.cancel()

    async def close(self) -> None:
        if self._doubting is not None:
            self._doubting.cancel()
        await _close([self._connection])  # the jumps stay, for the next attempt


def _abandon(opening: asyncio.Future) -> None:
    if not opening.cancelled() and opening.exception() is None:
        opening.result()[1].abort()


def _read_key(path: Path, encrypted: list[Path], *, required: bool = False) -> list[Any]:
    try:
        return list(asyncssh.load_keypairs(path))
    except (asyncssh.KeyImportError, asyncssh.KeyEncryptionError) as error:
        if "passphrase" in str(error).lower():
            encrypted.append(path)
        elif required:
            raise NeedsPerson(Need.SETUP, f"the ssh key {path} is not a private key") from None
    except (OSError, ValueError) as error:
        if required:
            raise NeedsPerson(Need.SETUP, f"cannot read the ssh key {path}") from error
    return []


async def _close(connections: list[Any]) -> None:
    for connection in reversed(connections):
        connection.close()
        try:
            async with asyncio.timeout(2):
                await connection.wait_closed()
        except TimeoutError:
            connection.abort()
        except (asyncssh.Error, OSError):
            pass


class SshTunnel(Tunnel):
    def __init__(
        self,
        via: Via,
        on_change: Any,
        *,
        root: Path,
        holders: Holders,
        key_file: str = "",
        jump: str = "",
        connect_timeout: float = 30,
    ) -> None:
        super().__init__(via, on_change)
        self.root = root
        self.holders = holders
        self.key_file = key_file
        self.jump = jump
        self.connect_timeout = connect_timeout
        self.refusals = refusals.Refusals(root)
        # answers that worked, kept for reconnecting: (destination, name), "" for a passphrase
        self.typed: dict[tuple[str, str], str] = {}
        self.remembered: dict[tuple[str, str], bool] = {}  # the last choice of "keep"
        self._jumps: list[tuple[str, Any]] = []  # open connections to jump hosts
        self._cuts = 0  # times in a row that a server hung up on a key
        self._files: list[Path] = [hostkeys.own_file(root)]
        self._seen: object = None  # their times, as they were when last read
        self._acted_seen = ""

    def _mended(self) -> bool:
        # each kind of trouble has its own sign: an edit to known_hosts says nothing about
        # a password, and must not send one again
        if self.status.need in (Need.HOST_KEY, Need.CHANGED_KEY):
            return self._stamps() != self._seen
        return self.refusals.stamp() != self._acted_seen

    def _stamps(self) -> object:
        stamps = []
        for path in self._files:
            try:
                stamps.append(path.stat().st_mtime_ns)
            except OSError:
                stamps.append(None)
        return tuple(stamps)

    def passphrase(self) -> str:
        return self.typed.get(("", _PASSPHRASE)) or self.holders.secrets().get(_PASSPHRASE, "")

    def saved_password(self, hop: Hop, target: bool) -> tuple[str, str]:
        """The password to send by itself, or "" and why a saved one is being kept back."""
        if typed := self.typed.get((hop.destination, _PASSWORD)):
            return typed, ""
        secrets = self.holders.secrets() if target else {}
        if not (password := secrets.get(_PASSWORD, "")):
            return "", ""
        owner = refusals.owner_of(password, secrets.get(_OWNER, ""))
        if owner and owner != hop.destination:
            return "", f"the saved one is for {owner}"
        refused = self.refusals.get(hop.destination)
        state = refused.password(password)
        if state == refusals.REFUSED or (state and not self.holders.can_ask):
            when = time.strftime("%d %b %H:%M", time.localtime(refused.at))
            return "", f"the saved one did not get in on {when}"
        return password, ""

    async def _chain(self, via: Via, jumps: list[Via], seen: int = 0) -> list[Hop]:
        """Every server to go through, `via` last."""
        hop = await resolve(via, self.root)
        if not jumps and hop.jump and hop.jump.lower() != "none":
            try:
                jumps = parse_jumps(hop.jump)
            except ValueError:
                raise NeedsPerson(
                    Need.SETUP, f"the ProxyJump of {via.host} in ~/.ssh/config cannot be used"
                ) from None
        if not jumps:
            return [hop]
        if seen >= _MAX_JUMPS:
            raise NeedsPerson(Need.SETUP, "the jump hosts go round in a circle")
        # the first of them may need a jump of its own, as with ssh
        first = await self._chain(jumps[0], [], seen + 1)
        return [*first, *[await resolve(j, self.root) for j in jumps[1:]], hop]

    async def _connect(self) -> Link:
        fresh, self._fresh = self._fresh, False  # a person asked for this attempt
        self._seen = self._stamps()  # in case the config cannot even be read
        self._acted_seen = self.refusals.stamp()
        try:
            hops = await self._chain(self.via, parse_jumps(self.jump))
        except (asyncssh.config.ConfigParseError, ValueError, getpass.GetPassWarning) as error:
            raise NeedsPerson(Need.SETUP, f"~/.ssh/config cannot be used: {clean(error)}") from None
        self._files = list(dict.fromkeys(p for hop in hops for p in hop.known_hosts))
        self._seen = self._stamps()  # before reading, so that no change is missed

        # a jump that is still open is used again: only what broke is signed in to again
        keep = 0
        for hop, (destination, connection) in zip(hops[:-1], self._jumps, strict=False):
            if hop.destination != destination or connection.is_closed():
                break
            keep += 1
        await _close([connection for _, connection in self._jumps[keep:]])
        del self._jumps[keep:]
        for hop in hops[keep:-1]:
            previous = self._jumps[-1][1] if self._jumps else None
            connection = await self._hop(hop, previous, False, fresh)
            self._jumps.append((hop.destination, connection))
        previous = self._jumps[-1][1] if self._jumps else None
        target = await self._hop(hops[-1], previous, True, fresh)

        if fresh:
            self.refusals.acted()
            self._acted_seen = self.refusals.stamp()
        link = SshLink([*(c for _, c in self._jumps), target], self.via.host)
        # twice: the first can sit out a delayed acknowledgement of the sign-in
        await link.ping()
        link.latency_ms = await link.ping()
        return link

    async def close(self) -> None:
        await super().close()
        jumps, self._jumps = self._jumps, []
        await _close([connection for _, connection in jumps])

    async def _keys(self, hop: Hop, target: bool) -> _Keys:
        """The key file, the agent's keys, the other files, and what needs a passphrase."""
        found = _Keys()
        first: list[Any] = []
        files: list[Any] = []
        key_file = Path(self.key_file).expanduser() if self.key_file else None
        if key_file and target:
            if not key_file.is_file():
                raise NeedsPerson(Need.SETUP, f"no ssh key file at {key_file}")
            first = _read_key(key_file, found.encrypted, required=True)
        for path in hop.identities:
            if path.is_file() and not (target and path == key_file):
                files += _read_key(path, found.encrypted)
        agent: list[Any] = []
        with contextlib.suppress(OSError, asyncssh.Error, ValueError):
            if hop.agent_path or (hop.agent_path == "" and os.name == "nt"):
                found.agent = await asyncssh.connect_agent(hop.agent_path)
            if found.agent is not None:
                agent = list(await found.agent.get_keys())
        if hop.identities_only:
            allowed = {key.public_data for key in [*first, *files]}
            for path in hop.identities:
                with contextlib.suppress(OSError, ValueError):
                    allowed.add(asyncssh.read_public_key(f"{path}.pub").public_data)
            agent = [key for key in agent if key.public_data in allowed]
        found.ready = [*first, *agent, *files]
        return found

    async def _hop(self, hop: Hop, previous: Any, target: bool, fresh: bool) -> Any:
        """Connect to one server, asking about its key if it is new."""
        if fresh:
            self.refusals.clear(hop.destination)
        any_type = False  # offer every kind of host key
        for _ in range(3):
            # many hashed lines take a while to go through
            known = await asyncio.to_thread(
                hostkeys.lookup,
                hop.known_hosts,
                hop.alias or hop.host,
                None if hop.alias else hop.port,
            )
            keys = await self._keys(hop, target)
            attempt = _Attempt()
            try:
                self._worth_trying(hop, target, keys)
                connection = await self._sign_in(
                    hop, previous, target, attempt, known, keys, any_type
                )
            except asyncssh.HostKeyNotVerifiable as error:
                await self._judge(hop, attempt, known, str(error))
                continue
            except asyncssh.KeyExchangeFailed as error:
                if "host key" not in str(error).lower():
                    raise
                if known.keys:
                    raise NeedsPerson(Need.CHANGED_KEY, self._key_changed(hop, known)) from None
                if not known.loose or any_type:
                    raise
                any_type = True  # the entry for the other port is of a kind not served here
                continue
            except (asyncssh.DisconnectError, OSError) as error:
                self._failed_sign_in(hop, target, attempt, keys, error)
                raise
            finally:
                keys.close()
            self._cuts = 0
            self._worked(hop, target, attempt)
            return connection
        raise NeedsPerson(Need.HOST_KEY, f"the host key keeps changing: {hop.name}")

    def _worth_trying(self, hop: Hop, target: bool, keys: _Keys) -> None:
        """Leave out what was refused before, and do not call when nothing else is left."""
        refused = self.refusals.get(hop.destination)
        if not refused:
            return
        keys.ready = [k for k in keys.ready if not refused.key(k.public_data)]
        if self.holders.can_ask or keys.ready or (keys.encrypted and self.passphrase()):
            return
        password, _ = self.saved_password(hop, target)
        if password:
            return
        when = time.strftime("%d %b %H:%M", time.localtime(refused.at))
        raise NeedsPerson(
            Need.SIGN_IN,
            f"refused on {when}, so not sent again: {hop.name}",
            terminal=not target,
        )

    def _worked(self, hop: Hop, target: bool, attempt: _Attempt) -> None:
        self.typed.update(attempt.typed)
        save = dict(attempt.to_save)
        # a saved password is tied to where it was accepted, the first time it is
        password = save.get(_PASSWORD)
        if target and not password and attempt.kept:
            secrets = self.holders.secrets()
            unbound = not refusals.owner_of(attempt.kept, secrets.get(_OWNER, ""))
            if secrets.get(_PASSWORD) == attempt.kept and unbound:
                password = attempt.kept
        if password:
            save[_OWNER] = refusals.bind(password, hop.destination)
        for name, value in save.items():
            self.holders.save(name, value)
        self.refusals.vindicate(hop.destination, attempt.passwords)

    def _failed_sign_in(
        self, hop: Hop, target: bool, attempt: _Attempt, keys: _Keys, error: Exception
    ) -> None:
        """Say whether trying again is safe: return for a fault of the network."""
        reason = str(getattr(error, "reason", ""))
        refused = isinstance(error, asyncssh.PermissionDenied) or (
            isinstance(error, asyncssh.DisconnectError) and "authentication" in reason.lower()
        )
        waiting = attempt.waiting
        if isinstance(error, TimeoutError) and not (waiting or attempt.secret_sent):
            return  # slow is not refused
        if not (refused or waiting or attempt.secret_sent):
            if not attempt.keys_offered:
                return
            self._cuts += 1
            if self._cuts < _CUTS:
                return
        self._cuts = 0
        for key in [k for k in self.typed if k[0] == hop.destination]:
            del self.typed[key]
        self._record(hop, attempt, keys, refused)
        need, detail = self._refused(hop, attempt, refused)
        # what a jump host asks for, and a one-time code, cannot come from another process
        terminal = need is Need.PROMPT or (not target and need is Need.PASSWORD)
        raise NeedsPerson(need, detail, terminal=terminal) from None

    def _record(self, hop: Hop, attempt: _Attempt, keys: _Keys, refused: bool) -> None:
        unfinished = attempt.need is Need.PROMPT or attempt.waiting in (Need.PROMPT, _TOUCH)
        if attempt.passwords:
            if unfinished or not refused:
                why = refusals.HALF
            elif attempt.coded:  # the other answer may be what was wrong
                return
            else:
                why = refusals.REFUSED
            self.refusals.record(hop.destination, passwords=attempt.passwords, why=why)
        elif refused and attempt.need is Need.NOTHING and not attempt.coded and not attempt.waiting:
            offered = [key.public_data for key in keys.ready]
            self.refusals.record(hop.destination, keys=offered)

    def _refused(self, hop: Hop, attempt: _Attempt, refused: bool) -> tuple[Need, str]:
        """The cause first and the machine last: a narrow screen cuts the end."""
        name = hop.name
        if attempt.waiting == _TOUCH:
            return Need.PROMPT, f"no touch or approval of your ssh key in time, for {name}"
        if isinstance(attempt.waiting, Need):
            return attempt.waiting, f"no answer in time, so the server hung up: {name}"
        need = attempt.need
        if attempt.withheld and not attempt.passwords:
            return Need.PASSWORD, f"password needed ({attempt.withheld}) for {name}"
        if need is Need.PASSWORD:
            return need, f"password needed for {name}"
        if need is Need.PROMPT:
            return need, f"a one-time code or other answer is needed by {name}"
        if attempt.secret_sent:
            return Need.SIGN_IN, f"password or code not accepted by {name}"
        if need is Need.PASSPHRASE:
            return need, f"passphrase of your ssh key needed for {name}"
        if not refused:
            return Need.SIGN_IN, f"hung up on your ssh key, more than once: {name}"
        return Need.SIGN_IN, f"no ssh key accepted: check the user name, or ssh-add one. {name}"

    def _key_changed(self, hop: Hop, known: hostkeys.Known) -> str:
        where = ", ".join(known.where)
        return (
            f"THE HOST KEY HAS CHANGED: see {where}. Remove that line only if you know why; "
            f"someone may be listening in to {hop.name}"
        )

    async def _judge(
        self, hop: Hop, attempt: _Attempt, known: hostkeys.Known, message: str
    ) -> None:
        """The server's key was not on record: refuse it, or ask about it and keep it."""
        key = attempt.offered
        if "revoked" in message.lower():
            raise NeedsPerson(Need.CHANGED_KEY, f"revoked host key, refused: {hop.name}")
        if known.keys:
            raise NeedsPerson(Need.CHANGED_KEY, self._key_changed(hop, known))
        if key is None:
            raise NeedsPerson(
                Need.CHANGED_KEY,
                f"host certificate from no authority you trust: {hop.name}",
            )
        async with self.holders.host_keys:
            # another tunnel may have asked about this machine while we waited
            again = await asyncio.to_thread(
                hostkeys.lookup,
                hop.known_hosts,
                hop.alias or hop.host,
                None if hop.alias else hop.port,
            )
            if key not in again.revoked and key in [*again.keys, *again.loose]:
                return
            await self._ask_about(hop, key)

    async def _ask_about(self, hop: Hop, key: Any) -> None:
        kind = key.get_algorithm()
        fingerprint = hostkeys.fingerprint(key)
        answer = None
        if self.holders.can_ask:
            self.note(f"waiting for you to check the host key of {hop.label}")
            answer = await self.holders.ask(
                Question(
                    Kind.HOST_KEY,
                    hop.name,
                    f"{hop.name} is new to you. Its {kind} key is {fingerprint}. Trust it?",
                    key_type=kind,
                    fingerprint=fingerprint,
                )
            )
            self.note("")
        if answer is None or answer.value.strip().lower() not in ("y", "yes"):
            raise NeedsPerson(
                Need.HOST_KEY,
                f"new host key, not yet accepted: {kind} {fingerprint} of {hop.name}",
            )
        hostkeys.remember(self.root, hop.alias or hop.host, None if hop.alias else hop.port, key)
        self._seen = self._stamps()  # our own change: not a person mending anything

    async def _sign_in(
        self,
        hop: Hop,
        previous: Any,
        target: bool,
        attempt: _Attempt,
        known: hostkeys.Known,
        keys: _Keys,
        any_type: bool,
    ) -> Any:
        def trusted(host: str, addr: str, port: int | None) -> tuple[list, list, list]:
            return [*known.keys, *known.loose], known.authorities, known.revoked

        options: dict[str, Any] = {
            "known_hosts": trusted,
            "x509_trusted_certs": None,
            "client_keys": None,  # they are offered by _Client, which can ask for passphrases
            "agent_path": None,
            "agent_forwarding": False,
            "x11_forwarding": False,
            "gss_host": None,
            "gss_kex": False,
            "gss_auth": False,
            "host_based_auth": False,
            "pkcs11_provider": None,
            "connect_timeout": None,  # ours, below, stands still while a person types
            "login_timeout": 0,
            "keepalive_interval": _KEEPALIVE,
            "keepalive_count_max": 3,
        }
        if previous is not None:
            options["tunnel"] = previous
        elif hop.jump:
            options["tunnel"] = None  # the jumps are made here, not by asyncssh
        if hop.via.port:
            options["port"] = hop.via.port
        if hop.via.user:
            options["username"] = hop.via.user
        if not hop.ciphers_chosen:
            # AES-GCM is near twice as fast here as ssh's usual first choice
            options["encryption_algs"] = "^aes128-gcm@openssh.com,aes256-gcm@openssh.com"
        if not known.authorities and not hop.host_keys_chosen:
            # with no authority to check it against, ask for the host's plain key
            options["server_host_key_algs"] = "-*-cert-v01@openssh.com"
        if any_type:
            options["server_host_key_algs"] = "default"
        if not hop.kex_chosen:
            options["kex_algs"] = "-*sha1*"  # ssh does not offer SHA-1 key exchange either
        try:
            async with asyncio.timeout(self.connect_timeout) as limit:
                return await asyncssh.connect(
                    hop.via.host,
                    client_factory=lambda: _Client(self, hop, attempt, target, keys, limit),
                    **options,
                )
        except asyncssh.ChannelOpenError as error:
            raise OSError(0, f"the jump host cannot reach it: {clean(error.reason)}") from None

    def _reason(self, error: Exception) -> str:
        if isinstance(error, socket.gaierror):
            return f"there is no machine called {self.via.host}, or no network"
        if isinstance(error, asyncssh.Error):
            return f"cannot connect to {self.via.host}: {clean(error.reason)}"
        return super()._reason(error)

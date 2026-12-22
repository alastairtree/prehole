"""A real ssh server (asyncssh's) on loopback, that forwards, and records what it was asked."""

from __future__ import annotations

import asyncio
from typing import Any

import asyncssh


class FakeSsh:
    """`names` are host names that only this server can look up."""

    def __init__(
        self,
        *,
        password: str | None = None,
        keys: list[Any] | None = None,
        code: str | None = None,  # ask this as a one-time code, after the password if both
        host_key: Any = None,
        port: int = 0,
        script: list[tuple[str, str]] | None = None,  # questions in turn, and their answers
        drop_on_key: bool = False,  # hang up while a key is being looked at
        drop_after_login: bool = False,
        **listen: Any,  # for asyncssh.listen, such as login_timeout
    ) -> None:
        self.password = password
        self.keys = keys or []
        self.code = code
        self.host_key = host_key or asyncssh.generate_private_key("ssh-ed25519")
        self.port = port
        self.script = script
        self.drop_on_key = drop_on_key
        self.drop_after_login = drop_after_login
        self.listen = listen
        self.answers: list[str] = []  # every answer to a scripted question
        self.keys_seen = 0
        self.names: dict[str, str] = {}
        self.requested: list[tuple[str, int]] = []  # every direct-tcpip asked for
        self.forward = True  # False: refuse, as AllowTcpForwarding no does
        self.logins = 0  # connections that got in
        self.failures = 0  # attempts that did not
        self.passwords_seen: list[str] = []
        self.users: list[str] = []
        self.connections: list[Any] = []
        self._acceptor: Any = None

    async def start(self) -> FakeSsh:
        owner = self

        class Server(asyncssh.SSHServer):
            def connection_made(self, conn):
                self.conn = conn
                self.authenticated = False
                owner.connections.append(conn)

            def connection_lost(self, exc):
                if not self.authenticated:
                    owner.failures += 1

            def begin_auth(self, username):
                owner.users.append(username)
                return bool(owner.password or owner.keys or owner.code or owner.script)

            def auth_completed(self):
                self.authenticated = True
                owner.logins += 1
                if owner.drop_after_login:
                    asyncio.get_running_loop().call_later(0.05, self.conn.abort)

            def public_key_auth_supported(self):
                return bool(owner.keys)

            def validate_public_key(self, username, key):
                owner.keys_seen += 1
                if owner.drop_on_key:
                    self.conn.abort()
                return any(key.public_data == each.public_data for each in owner.keys)

            def password_auth_supported(self):
                return owner.password is not None and owner.code is None

            def validate_password(self, username, password):
                owner.passwords_seen.append(password)
                return password == owner.password

            def kbdint_auth_supported(self):
                return owner.code is not None or owner.script is not None

            def get_kbdint_challenge(self, username, lang, submethods):
                if owner.script is not None:
                    self.step = 0
                    return "", "", "", [(owner.script[0][0], False)]
                return "", "", "", [("Verification code: ", False)]

            def validate_kbdint_response(self, username, responses):
                if owner.script is not None:
                    owner.answers += list(responses)
                    if list(responses) != [owner.script[self.step][1]]:
                        return False
                    self.step += 1
                    if self.step == len(owner.script):
                        return True
                    return "", "", "", [(owner.script[self.step][0], False)]
                return list(responses) == [owner.code]

            def connection_requested(self, host, port, orig_host, orig_port):
                owner.requested.append((host, port))
                if not owner.forward:  # in OpenSSH's words
                    raise asyncssh.ChannelOpenError(
                        asyncssh.OPEN_ADMINISTRATIVELY_PROHIBITED, "open failed"
                    )
                return self.conn.forward_connection(owner.names.get(host, host), port)

        self._acceptor = await asyncssh.listen(
            "127.0.0.1",
            self.port,
            server_factory=Server,
            server_host_keys=[self.host_key],
            gss_host=None,
            **self.listen,
        )
        self.port = self._acceptor.get_port()
        return self

    def backends_asked(self) -> list[tuple[str, int]]:
        return list(self.requested)

    @property
    def known_line(self) -> str:
        kind, data = self.host_key.export_public_key("openssh").decode().split()[:2]
        return f"[127.0.0.1]:{self.port} {kind} {data}\n"

    def drop(self) -> None:
        """Cut every connection, as a network that goes away does."""
        for conn in self.connections:
            conn.abort()
        self.connections = []

    async def stop(self) -> None:
        if self._acceptor is None:
            return
        self._acceptor.close()
        self.drop()
        await self._acceptor.wait_closed()
        self._acceptor = None
        await asyncio.sleep(0)

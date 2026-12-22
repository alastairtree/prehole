"""Where a tunnel goes: reading and checking the text of `tunnel.via` and `tunnel.jump`."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

# Strict, because an ssh config may substitute a host or user into a command of its own
# (ProxyCommand, Match exec): nothing a shell reads is let through.
_HOST_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_.])?\Z")
_USER_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.@+\\-]*[A-Za-z0-9_.])?\Z")
_NO_PASSWORD = "leave the password out: prehole secret NAME ssh_password keeps it private"  # noqa: S105


@dataclass(frozen=True)
class Via:
    """One ssh server, or a SOCKS proxy."""

    host: str
    port: int | None = None  # None: the ssh config's, or 22
    user: str = ""
    scheme: str = "ssh"  # or "socks5"

    @property
    def label(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        user = f"{self.user}@" if self.user else ""
        port = f":{self.port}" if self.port else ""
        prefix = "socks5://" if self.scheme == "socks5" else ""
        return f"{prefix}{user}{host}{port}"


def _checked_host(host: str) -> str:
    if ":" in host:
        try:
            ipaddress.IPv6Address(host.partition("%")[0])
        except ValueError:
            raise ValueError("that is not a host name or address") from None
        if not re.fullmatch(r"[0-9A-Fa-f:.]+(%[A-Za-z0-9_.-]+)?", host):
            raise ValueError("that is not a host name or address")
        return host
    if host.startswith("-"):
        raise ValueError("a host cannot start with '-'")
    if not _HOST_RE.match(host):
        raise ValueError("that is not a host name or address")
    return host


def _port(text: str) -> int:
    if not (text.isascii() and text.isdigit() and 0 < int(text) < 65536):
        raise ValueError("the port is not a number from 1 to 65535")
    return int(text)


def parse_via(text: str) -> Via:
    """`[user@]host[:port]`, `ssh://...` or `socks5://host:port`; raises ValueError."""
    # no message here may quote the text: it can hold a password someone typed by mistake
    if any(c.isspace() or not c.isprintable() for c in text):
        raise ValueError("it cannot hold spaces or control characters")
    scheme = "ssh"
    if "://" in text:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        if scheme not in ("ssh", "socks5"):
            raise ValueError("only ssh:// and socks5:// can be used")
        if parts.password is not None:
            raise ValueError(_NO_PASSWORD)
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise ValueError("a tunnel address has no path")
        text = parts.netloc
    user, at, rest = text.rpartition("@")
    if at:
        if ":" in user:
            raise ValueError(_NO_PASSWORD)
        if not _USER_RE.match(user):
            raise ValueError("that is not a user name")
    port: int | None = None
    if rest.startswith("["):
        host, bracket, after = rest[1:].partition("]")
        if not bracket or (after and not after.startswith(":")) or ":" not in host:
            raise ValueError("that is not a host name or address")
        if after:
            port = _port(after[1:])
    elif rest.count(":") == 1:
        host, _, number = rest.partition(":")
        port = _port(number)
    else:
        host = rest
    host = _checked_host(host)
    if scheme == "socks5":
        if port is None:
            raise ValueError("a SOCKS proxy needs a port, like socks5://127.0.0.1:1080")
        if user:
            raise ValueError("SOCKS proxies that ask for a password are not supported")
    return Via(host, port, user, scheme)


def parse_jumps(text: str) -> list[Via]:
    """`-J` style: machines to go through first, separated by commas."""
    hops = [parse_via(part) for part in text.split(",")] if text else []
    if any(hop.scheme != "ssh" for hop in hops):
        raise ValueError("only ssh machines can be jumped through")
    return hops

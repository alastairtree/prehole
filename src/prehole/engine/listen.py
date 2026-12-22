"""Opening the local listening sockets, and the run file that says a proxy is up."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import socket
import sys
import time

from ..paths import Home


def open_sockets(host: str, port: int) -> list[socket.socket]:
    """Bound sockets for the address; for loopback IPv4 also `::1`, on the same port."""
    attempts = 20 if port == 0 else 1
    for attempt in range(attempts):
        first = _bind(socket.AF_INET, host, port)
        if host != "127.0.0.1" or not socket.has_ipv6:
            return [first]
        try:
            return [first, _bind(socket.AF_INET6, "::1", first.getsockname()[1])]
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                return [first]  # no IPv6 loopback here
            first.close()
            if attempt == attempts - 1:
                raise
    raise AssertionError("unreachable")


def _bind(family: socket.AddressFamily, host: str, port: int) -> socket.socket:
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        # lets a restart reuse a port in TIME_WAIT; on Windows it would let others steal it
        if os.name == "posix":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind((host, port))
        sock.setblocking(False)
    except BaseException:
        sock.close()
        raise
    return sock


def write_run_file(home: Home, slug: str, url: str) -> None:
    path = home.run_file(slug)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    data = json.dumps({"pid": os.getpid(), "url": url, "started_at": time.time()})
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as file:
        file.write(data)
    temporary.replace(path)


def read_run_file(home: Home, slug: str) -> dict | None:
    try:
        data = json.loads(home.run_file(slug).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def remove_run_file(home: Home, slug: str) -> None:
    """Remove it if it is ours."""
    if (read_run_file(home, slug) or {}).get("pid") == os.getpid():
        with contextlib.suppress(OSError):
            home.run_file(slug).unlink()


def other_owner(home: Home, slug: str, port: int) -> int | None:
    """The pid of another live prehole that serves this profile on this port."""
    data = read_run_file(home, slug) or {}
    pid = data.get("pid")
    if not isinstance(pid, int) or pid == os.getpid() or pid <= 0:
        return None
    if not str(data.get("url", "")).endswith(f":{port}"):
        return None
    return pid if _alive(pid) else None


def _alive(pid: int) -> bool:
    if sys.platform == "win32":  # os.kill(pid, 0) would send Ctrl+C there
        import ctypes

        kernel = ctypes.windll.kernel32
        handle = kernel.OpenProcess(0x1000, False, pid)  # query limited information
        if handle:
            kernel.CloseHandle(handle)
        return bool(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True

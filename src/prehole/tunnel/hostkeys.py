"""Host keys: the person's known_hosts files are read, and only prehole's own is written."""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import asyncssh
import filelock


@dataclass
class Known:
    """What the files say about one host."""

    keys: list[Any] = field(default_factory=list)
    loose: list[Any] = field(default_factory=list)  # for the name alone, when a port is asked
    authorities: list[Any] = field(default_factory=list)
    revoked: list[Any] = field(default_factory=list)
    where: list[str] = field(default_factory=list)  # "file line 3", for each of `keys`


def own_file(root: Path) -> Path:
    return root / "known_hosts"


def files(user: object, system: object, root: Path) -> list[Path]:
    """The files to look in: ssh's (or what its config names), then prehole's own."""

    def named(value: object, default: list[str]) -> list[str]:
        items = value if isinstance(value, list) else []
        return [str(item) for item in items if str(item).lower() != "none"] if items else default

    system_folder = (
        Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / "ssh"
        if os.name == "nt"
        else Path("/etc/ssh")
    )
    paths = named(user, ["~/.ssh/known_hosts", "~/.ssh/known_hosts2"])
    paths += named(system, [str(system_folder / f"ssh_known_hosts{end}") for end in ("", "2")])
    return [*(Path(p).expanduser() for p in paths), own_file(root)]


def _lines(paths: Iterable[Path]) -> Iterable[tuple[Path, int, Any]]:
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            try:  # one line at a time, to know which one it was, and to skip a bad one
                yield path, number, asyncssh.import_known_hosts(line)
            except (ValueError, UnicodeError):
                continue


def lookup(paths: Iterable[Path], host: str, port: int | None) -> Known:
    """What is on record for a host and port.

    With nothing for the port, an entry for the name alone may vouch for a key, as with ssh, but
    never says that a different one has changed: it is another server.
    """
    host = host.lower()
    lines = list(_lines(paths))
    known = Known()
    exact = f"[{host}]:{port}" if port and port != 22 else host
    for name in dict.fromkeys([exact, host]):
        for path, number, entry in lines:
            keys, authorities, revoked, *_ = entry.match(name, "", None)
            if name == exact:
                known.keys += keys
                known.where += [f"{path} line {number}"] * len(keys)
            else:
                known.loose += keys
            known.authorities += authorities
            known.revoked += revoked
        if known.keys or known.authorities:
            break
    return known


def fingerprint(key: Any) -> str:
    return key.get_fingerprint("sha256")


def remember(root: Path, host: str, port: int | None, key: Any) -> None:
    """Add an accepted key to prehole's own file, readable by its owner only."""
    name = host.lower() if not port or port == 22 else f"[{host.lower()}]:{port}"
    kind, data = key.export_public_key("openssh").decode("ascii").split()[:2]
    path = own_file(root)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with filelock.FileLock(path.with_suffix(".lock"), mode=0o600):
        handle = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(handle, "a", encoding="utf-8", newline="\n") as file:
            # a file edited by hand may not end its last line
            gap = ""
            if path.stat().st_size:
                with path.open("rb") as before:
                    before.seek(-1, os.SEEK_END)
                    gap = "" if before.read(1) == b"\n" else "\n"
            file.write(f"{gap}{name} {kind} {data}\n")

"""What servers have refused, remembered between runs so that it is not sent to them again.

A refused password sent again by the next `prehole exec` is another failed sign-in, and enough of
those lock an account. Only salted hashes are kept, in `run/`. A person clears them, with
`prehole tunnel NAME` or the try-again key; a secret that has changed no longer matches.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
import tempfile
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import filelock

REFUSED = "refused"
HALF = "half"  # sent, and never judged: not sent again while there is nobody to finish
_ROUNDS = 50_000
# a home that cannot be written still stops in this process
_UNWRITABLE = (OSError, filelock.Timeout)


def digest(secret: str | bytes, salt: str, rounds: int = _ROUNDS) -> str:
    data = secret.encode("utf-8", "surrogateescape") if isinstance(secret, str) else secret
    return hashlib.pbkdf2_hmac("sha256", data, bytes.fromhex(salt), rounds).hex()


def bind(password: str, destination: str) -> str:
    """What to keep beside a saved password: whose it is."""
    salt = secrets.token_hex(16)
    return f"{destination} {salt} {digest(password, salt)}"


def owner_of(password: str, binding: str) -> str:
    """Whose a saved password is. "" when nothing says, or it was changed since."""
    try:
        owner, salt, hashed = binding.split(" ")
        return owner if digest(password, salt) == hashed else ""
    except ValueError:
        return ""


@dataclass(frozen=True)
class Refusal:
    """What one destination has turned away."""

    salt: str = ""
    at: float = 0
    passwords: dict[str, str] = field(default_factory=dict)  # hash: REFUSED or HALF
    keys: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.passwords or self.keys)

    def password(self, value: str) -> str:
        """REFUSED, HALF, or "" for a password that may be sent."""
        return self.passwords.get(digest(value, self.salt), "") if self.passwords else ""

    def key(self, public: bytes) -> bool:
        return bool(self.keys) and digest(public, self.salt, 1) in self.keys


class Refusals:
    """The file of refusals under one prehole home."""

    def __init__(self, root: Path) -> None:
        # a name starting with a dot cannot be taken for a proxy's run file
        self._file = root / "run" / ".ssh-refused.json"
        self._acted = root / "run" / ".ssh-acted"

    def _read(self) -> dict[str, Any]:
        try:
            data = json.loads(self._file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _write(self, data: dict[str, Any]) -> None:
        handle, temporary = tempfile.mkstemp(dir=self._file.parent, prefix=".", suffix=".tmp")
        with os.fdopen(handle, "w", encoding="utf-8") as file:
            json.dump(data, file)
        Path(temporary).replace(self._file)

    def _lock(self) -> filelock.FileLock:
        self._file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        return filelock.FileLock(self._file.with_suffix(".lock"), mode=0o600, timeout=5)

    def get(self, destination: str) -> Refusal:
        try:
            entry = self._read()[destination]
            return Refusal(
                str(entry["salt"]),
                float(entry["at"]),
                dict(entry["passwords"]),
                tuple(entry["keys"]),
            )
        except (KeyError, TypeError, ValueError):
            return Refusal()

    def record(
        self,
        destination: str,
        *,
        passwords: Iterable[str] = (),
        keys: Iterable[bytes] = (),
        why: str = REFUSED,
    ) -> None:
        with contextlib.suppress(*_UNWRITABLE), self._lock():
            data = self._read()
            old = self.get(destination)
            salt = old.salt or secrets.token_hex(16)
            hashed = dict(old.passwords)
            for password in passwords:
                if hashed.get(value := digest(password, salt)) != REFUSED:
                    hashed[value] = why
            data[destination] = {
                "salt": salt,
                "at": time.time(),
                "passwords": hashed,
                "keys": sorted({*old.keys, *(digest(key, salt, 1) for key in keys)}),
            }
            self._write(data)

    def clear(self, destination: str) -> None:
        if destination not in self._read():
            return
        with contextlib.suppress(*_UNWRITABLE), self._lock():
            data = self._read()
            data.pop(destination, None)
            self._write(data)

    def vindicate(self, destination: str, passwords: Iterable[str]) -> None:
        """These got in. What else was refused stays refused."""
        if not (old := self.get(destination)):
            return
        good = {digest(password, old.salt) for password in passwords}
        if not good & old.passwords.keys():
            return
        with contextlib.suppress(*_UNWRITABLE), self._lock():
            data = self._read()
            kept = data.get(destination, {}).get("passwords", {})
            for value in good:
                kept.pop(value, None)
            self._write(data)

    def acted(self) -> None:
        """Note that a person got a tunnel open: others that wait for one may look again."""
        with contextlib.suppress(*_UNWRITABLE), self._lock():
            self._acted.write_text(secrets.token_hex(8), encoding="utf-8")

    def stamp(self) -> str:
        try:
            return self._acted.read_text(encoding="utf-8")
        except OSError:
            return ""

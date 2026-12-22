"""Reading what a person types for a tunnel, a whole pasted ssh command included."""

from __future__ import annotations

import ntpath
import os
import posixpath
import shlex

from pydantic import ValidationError

from prehole.profile import Tunnel

# options that change nothing about a tunnel prehole runs itself
# (-A, -X and -Y ask for forwarding, which prehole never does)
_HARMLESS = set("fNnTtqvCKAXY")
_TAKES_VALUE = set("BbcDEeFIiJLlmOoPpQRSWw")
_HINTS = {
    "L": "give the address as the URL instead, and prehole needs no local port",
    "D": "for a tunnel that is already open, use socks5://127.0.0.1:PORT",
}
_O_OPTIONS = {"user": "l", "port": "p", "identityfile": "i", "proxyjump": "J"}
_O_HARMLESS = {"serveraliveinterval", "serveralivecountmax", "exitonforwardfailure", "compression"}


def absolute_key(path: str) -> str:
    """A key file as it will be found later, wherever prehole is started from."""
    if not path or path.startswith("~") or posixpath.isabs(path) or ntpath.isabs(path):
        return path
    return os.path.abspath(path)  # noqa: PTH100 - as typed, links not followed


def _typed(text: str) -> str:
    """What was typed or pasted, without a shell's prompt in front."""
    return text.strip().removeprefix("$ ").strip()


def looks_like_ssh(text: str) -> bool:
    words = _typed(text).split()
    program = words[0].replace("\\", "/").rpartition("/")[2].lower() if words else ""
    return len(words) > 1 and program in ("ssh", "ssh.exe")


def _words(text: str) -> list[str]:
    lexer = shlex.shlex(text.replace("\\\n", " "), posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    lexer.escape = ""  # a backslash is a folder separator in a Windows path
    try:
        return list(lexer)
    except ValueError:
        raise ValueError("that ssh command has a quote that is not closed") from None


def _tunnel(**fields: str) -> Tunnel:
    try:
        return Tunnel(**fields)
    except ValidationError as error:
        first = error.errors(include_url=False, include_input=False)[0]
        raise ValueError(first["msg"].removeprefix("Value error, ")) from None


def parse_ssh(text: str) -> Tunnel:
    """The tunnel an ssh command describes. Nothing is run; what cannot be done is an error."""
    words = _words(_typed(text))[1:]
    found: dict[str, str] = {}
    jumps: list[str] = []
    keys: list[str] = []
    refused: list[str] = []
    target = ""
    position = 0

    def take(letter: str, value: str) -> None:
        if letter == "i":
            keys.append(value)
        elif letter == "J":
            jumps.append(value)
        elif letter in "pl":
            found.setdefault(letter, value)
        elif letter == "o":
            name, _, rest = value.replace(" ", "=", 1).partition("=")
            if known := _O_OPTIONS.get(name.strip().lower()):
                take(known, rest.strip(" ="))
            elif name.strip().lower() not in _O_HARMLESS:
                refused.append(f"-o {name}")
        else:
            refused.append(f"-{letter}")

    while position < len(words):
        word = words[position]
        position += 1
        if word == "--":
            continue
        if not word.startswith("-") or word == "-":
            if target:
                raise ValueError(
                    "a tunnel runs no command on the far machine: remove what follows it"
                )
            target = word
            continue
        letters = word[1:]
        while letters:
            letter, letters = letters[0], letters[1:]
            if letter in _HARMLESS:
                continue
            if letter not in _TAKES_VALUE:
                refused.append(f"-{letter}")
                continue
            value = letters
            if not value:
                if position >= len(words):
                    raise ValueError(f"-{letter} needs a value")
                value = words[position]
                position += 1
            take(letter, value)
            break

    if refused:
        hints = [_HINTS[name[1:]] for name in refused if name[1:] in _HINTS]
        extra = f" ({hints[0]})" if hints else ""
        raise ValueError(f"leave out {', '.join(refused)}: a tunnel cannot do that{extra}")
    if not target:
        raise ValueError("that ssh command does not say which machine to go to")
    if len(keys) > 1:
        raise ValueError("only one -i key file can be given: put the others in ~/.ssh/config")

    address = target.removeprefix("ssh://")
    user, at, rest = address.rpartition("@")
    if not at and "l" in found:
        user = found["l"]
    if port := found.get("p"):
        if ":" in rest and not rest.startswith("["):
            rest = rest if rest.count(":") == 1 else f"[{rest}]:{port}"
        elif "]:" not in rest:
            rest = f"{rest}:{port}"
    via = f"{user}@{rest}" if user else rest
    key_file = absolute_key(keys[0]) if keys else ""
    return _tunnel(via=via, key_file=key_file, jump=",".join(jumps))


def _unreadable(text: str) -> str:
    """What to say about something with spaces in it that is not an ssh command."""
    words = text.split()
    if words[0] == "sudo":
        return "leave out sudo: prehole signs in as you"
    if "-p" in words[:-1] and words[0] != "-p":
        port = words[words.index("-p") + 1]
        return f"write it as {words[0]}:{port}, or as ssh -p {port} {words[0]}"
    return "that is neither user@host nor an ssh command"


def parse_where(text: str, *, key_file: str = "", jump: str = "") -> Tunnel:
    """A tunnel from `--via`, a setting or a text box; `key_file` and `jump` add to it."""
    text = _typed(text)
    key_file = absolute_key(key_file)
    if not looks_like_ssh(text):
        if len(text.split()) > 1:
            raise ValueError(_unreadable(text))
        return _tunnel(via=text, key_file=key_file, jump=jump)
    parsed = parse_ssh(text)
    return _tunnel(via=parsed.via, key_file=key_file or parsed.key_file, jump=jump or parsed.jump)

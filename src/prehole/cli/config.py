"""Settings from the command line: set, get, edit."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import tempfile
import tomllib
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer

from prehole.cli.common import (
    SENSITIVE,
    CliError,
    Name,
    UsageError,
    complain,
    interactive,
    open_store,
    pick,
    shown_headers,
    split_name,
)

if TYPE_CHECKING:
    from prehole.profile import Profile

# tables whose keys are the person's own
_OPEN = {
    ("headers", "set"),
    ("client", "env"),
    ("client", "exec_env"),
    ("oauth", "extra_params"),
}


def _validated(data: dict[str, Any]) -> Profile:
    """A profile from `data`, or one sentence about what is wrong with it."""
    from pydantic import ValidationError

    from prehole.engine.policy import PolicyEngine
    from prehole.profile import Profile

    try:
        profile = Profile.model_validate(data)
        PolicyEngine(profile.policy)
    except ValidationError as error:
        first = error.errors(include_url=False)[0]
        where = ".".join(str(part) for part in first["loc"])
        message = first["msg"].removeprefix("Value error, ")
        if first["type"] == "extra_forbidden":
            message = "is not a setting prehole knows"
        raise CliError(f"{where}: {message}" if where else message) from None
    except ValueError as error:
        raise CliError(str(error)) from None
    return profile


def _split_list(value: str) -> list[str]:
    """Split on commas, keeping "GET,POST /path" in one piece."""
    from prehole.engine.policy import METHODS

    items: list[str] = []
    methods = ""
    for piece in value.split(","):
        if piece.strip().upper() in METHODS:
            methods += f"{piece.strip()},"
        elif piece.strip() or methods:
            items.append((methods + piece.strip()).strip())
            methods = ""
    if methods:
        items.append(methods.rstrip(","))
    return items


def _walk(data: dict[str, Any], keys: list[str], key: str) -> Any:
    node: Any = data
    for part in keys:
        if not isinstance(node, dict) or part not in node:
            raise CliError(f"there is no setting {key!r}: see prehole show --json")
        node = node[part]
    return node


def _assign(data: dict[str, Any], assignment: str) -> None:
    key, sep, value = assignment.partition("=")
    if not sep or not key:
        raise UsageError(f"{assignment!r} is not KEY=VALUE")
    append = key.endswith("+")
    keys = key.removesuffix("+").split(".")
    path = tuple(keys[:-1])
    if key == "tunnel.via" and _pasted_ssh(data, value):
        return
    if key == "tunnel.key_file":
        from prehole.tunnel.command import absolute_key

        value = absolute_key(value)
    if path[:1] == ("oauth",) and data.get("oauth") is None:
        data["oauth"] = {}
    node = data
    for part in path:
        child = node.get(part)
        if not isinstance(child, dict):
            raise CliError(f"there is no setting {key.removesuffix('+')!r}")
        node = child
    last = keys[-1]
    if path in _OPEN:
        if path == ("headers", "set") and value and SENSITIVE.search(last) and "{" not in value:
            raise CliError(
                f"{last} looks like a credential, and the profile is shareable: "
                "use {secret:NAME} and prehole secret"
            )
        if value:
            node[last] = value
        else:
            node.pop(last, None)
        return
    current = node.get(last)
    if isinstance(current, list):
        items = _split_list(value)
        node[last] = [*current, *items] if append else items
    elif append:
        raise CliError(f"{key.removesuffix('+')} is not a list, so there is nothing to add to")
    elif value.lower() in ("", "none") and last in ("oauth", "strip_cookies"):
        node[last] = None
    elif isinstance(current, dict):
        raise CliError(f"{key} is a group of settings: set one inside it, like {key}.NAME")
    else:
        node[last] = value


def _pasted_ssh(data: dict[str, Any], value: str) -> bool:
    """Take a whole ssh command apart into the tunnel's settings."""
    from prehole.tunnel.command import looks_like_ssh, parse_ssh

    if not looks_like_ssh(value):
        return False
    try:
        parsed = parse_ssh(value)
    except ValueError as error:
        raise CliError(f"tunnel.via: {error}") from None
    # a whole command says all of it: no key or jump is left over from the last one
    data["tunnel"].update(via=parsed.via, key_file=parsed.key_file, jump=parsed.jump)
    return True


def set_(
    args: Annotated[list[str], typer.Argument(metavar="NAME KEY=VALUE...")],
) -> None:
    """Change settings: policy.read_only=true, listen.port=8000, policy.deny+=/admin/**"""
    ref = None if "=" in args[0] else args[0]
    assignments = args[1:] if ref is not None else args
    if not assignments:
        raise UsageError("say what to set: KEY=VALUE")
    store = open_store()
    slug = pick(store, ref)

    def change(profile: Profile) -> Profile:
        data = profile.model_dump(by_alias=True, mode="json")
        for assignment in assignments:
            _assign(data, assignment)
        return _validated(data)

    store.update(slug, change)
    print(f"Saved {slug}.")


def get(
    args: Annotated[list[str], typer.Argument(metavar="NAME KEY")],
) -> None:
    """Print one setting."""
    ref, (key,) = split_name(args, 1)
    store = open_store()
    slug = pick(store, ref)
    profile = store.load(slug)
    data = profile.model_dump(by_alias=True, mode="json")
    data["headers"]["set"] = shown_headers(profile.headers.set)
    value = _walk(data, key.split("."), key)
    if isinstance(value, bool):
        print("true" if value else "false")
    elif isinstance(value, list):
        print(",".join(str(v) for v in value))
    elif isinstance(value, dict):
        print(json.dumps(value))
    else:
        print("" if value is None else value)


def _editor() -> list[str]:
    command = os.environ.get("VISUAL") or os.environ.get("EDITOR")
    if not command:
        command = "notepad" if os.name == "nt" else "vi"
    if os.name != "nt":
        return shlex.split(command)
    # backslashes separate folders there, and the quotes stay on
    return [part.strip('"') for part in shlex.split(command, posix=False)]


def edit(name: Name = None) -> None:
    """Open a profile in your editor; it is checked before it replaces the file."""
    store = open_store()
    slug = pick(store, name)
    path = store.home.profile_file(slug)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".edit-", suffix=".toml")
    draft = Path(temporary)
    try:
        original = path.read_bytes()
        with os.fdopen(handle, "wb") as file:
            file.write(original)
        while True:
            editor = _editor()
            try:
                code = subprocess.run([*editor, str(draft)], check=False).returncode  # noqa: S603
            except FileNotFoundError:
                raise CliError(f"cannot run the editor {editor[0]!r}: set EDITOR") from None
            if code:
                raise CliError("the editor gave up, nothing changed")
            if draft.read_bytes() == original:
                print("Nothing changed.")
                return
            try:
                try:
                    data = tomllib.loads(draft.read_text(encoding="utf-8-sig"))
                except (tomllib.TOMLDecodeError, UnicodeError) as error:
                    raise CliError(f"not valid TOML: {error}") from None
                _validated(data)
                break
            except CliError as error:
                if not interactive():
                    raise CliError(f"{error}; {slug} is unchanged") from None
                complain(error)
                if not typer.confirm("Edit it again?", default=True):
                    raise CliError(f"{slug} is unchanged") from None
        draft.replace(path)
        print(f"Saved {slug}.")
    finally:
        draft.unlink(missing_ok=True)

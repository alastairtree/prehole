"""Text to paste into a shell: assignments, quoted words, and references to variables."""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Iterable, Mapping
from enum import StrEnum

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_PLAIN = re.compile(r"[\w@%+=:,./-]+\Z", re.ASCII)
# PowerShell also ends a single quoted string at the typographic quotes
_POWERSHELL_QUOTES = re.compile("(['‘’‚‛])")


class Shell(StrEnum):
    bash = "bash"
    zsh = "zsh"
    fish = "fish"
    powershell = "powershell"
    dotenv = "dotenv"


def current(environ: Mapping[str, str] = os.environ, system: str = os.name) -> Shell:
    """The shell the person most likely pastes into."""
    name = re.split(r"[/\\]", environ.get("SHELL", ""))[-1].removesuffix(".exe")
    if name in (Shell.bash, Shell.zsh, Shell.fish):
        return Shell(name)
    return Shell.powershell if system == "nt" else Shell.bash


def _spelled_out(char: str) -> bool:
    """Whether a character could act on the terminal it is pasted into."""
    return not char.isprintable() and char not in "\n\t"


def quote(text: str, shell: Shell) -> str:
    """One word of a command; control characters are spelled out, so a paste cannot act on them."""
    if shell is Shell.powershell:
        if not any(map(_spelled_out, text)):
            return "'" + _POWERSHELL_QUOTES.sub(r"\1\1", text) + "'"
        out = []
        for char in text:
            if _spelled_out(char):
                units = char.encode("utf-16-be", "surrogatepass")
                pairs = (units[i : i + 2].hex() for i in range(0, len(units), 2))
                out += [f"$([char]0x{unit})" for unit in pairs]
            else:
                out.append("`" + char if char in '`$"“”„' else char)
        return '"' + "".join(out) + '"'
    if shell is Shell.fish:
        if _PLAIN.match(text):
            return text
        out = []
        for char in text:
            if _spelled_out(char):
                raw = char.encode("utf-8", "surrogateescape")
                out.append("'" + "".join(f"\\X{byte:02x}" for byte in raw) + "'")
            else:
                out.append("\\" + char if char in "\\'" else char)
        return "'" + "".join(out) + "'"
    if not any(map(_spelled_out, text)):
        return shlex.quote(text)
    out = []
    for byte in text.encode("utf-8", "surrogateescape"):
        char = chr(byte)
        if char in "\\'":
            out.append("\\" + char)
        else:
            out.append(char if 32 <= byte < 127 else f"\\x{byte:02x}")
    return "$'" + "".join(out) + "'"


def assign(name: str, value: str, shell: Shell) -> str:
    """The line that sets an environment variable."""
    if shell is Shell.fish:
        return f"set -gx {name} {quote(value, shell)};"
    if shell is Shell.powershell:
        return f"$env:{name} = {quote(value, shell)}"
    if shell is Shell.dotenv:
        escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
        escaped = escaped.replace("\n", "\\n").replace("\r", "\\r")
        return f'{name}="{escaped}"'
    return f"export {name}={quote(value, shell)}"


def assignments(env: Mapping[str, str], shell: Shell) -> list[str]:
    """A line for each variable; a name no shell can hold is left out."""
    return [assign(name, value, shell) for name, value in env.items() if _NAME.match(name)]


def variable(name: str, shell: Shell) -> str:
    """A reference to an environment variable, for use inside double quotes."""
    return f"${{env:{name}}}" if shell is Shell.powershell else f"${name}"


def run_in(command: str, shell: Shell) -> str:
    """The words that make `prehole exec` run a line of shell."""
    program = "powershell -Command" if shell is Shell.powershell else "sh -c"
    return f"{program} {quote(command, shell)}"


def curl(words: Iterable[str], body: str, shell: Shell) -> str:
    """A curl command of words that are already quoted, sending a body."""
    if shell is not Shell.powershell:
        data = ["--data-raw", quote(body, shell)] if body else []
        return " ".join(["curl", *words, *data])
    # plain `curl` is something else in Windows PowerShell, which also mangles quotes in arguments,
    # and adds a byte order mark to what it pipes: only a file gets the body there as it is
    line = " ".join(["curl.exe", *words])
    if not body:
        return line
    write = f"[IO.File]::WriteAllText($f, {quote(body, shell)})"
    send = f'{line} --data-binary "@$f"'
    # .NET's own calls, as cmdlets go missing when one PowerShell is started from the other
    make, drop = "$f = [IO.Path]::GetTempFileName()", "[IO.File]::Delete($f)"
    return f"& {{ {make}; try {{ {write}; {send} }} finally {{ {drop} }} }}"

"""Text to paste into a shell: assignments, quoted words, and references to variables."""

from __future__ import annotations

import os
import re
import shlex
import unicodedata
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
    docker = "docker"  # `docker run --env-file`: what follows the = is the value, quotes and all


def current(environ: Mapping[str, str] = os.environ, system: str = os.name) -> Shell:
    """The shell the person most likely pastes into."""
    name = re.split(r"[/\\]", environ.get("SHELL", ""))[-1].removesuffix(".exe")
    if name in (Shell.bash, Shell.zsh, Shell.fish):
        return Shell(name)
    return Shell.powershell if system == "nt" or name == "pwsh" else Shell.bash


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
    """The line that sets an environment variable; ValueError when docker cannot hold the value."""
    if shell is Shell.docker:
        if any(unicodedata.category(char) in ("Cc", "Cs", "Zl", "Zp") for char in value):
            raise ValueError(f"{name} holds a line break or other control character")
        return f"{name}={value}"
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


# -- the commands prehole offers ------------------------------------------------------------

_BARE = re.compile(r"[A-Za-z0-9_./][A-Za-z0-9_./-]*\Z")  # plain to every shell, PowerShell too
_REFERENCE = re.compile(r"\$([A-Z_][A-Z0-9_]*)")


def word(text: str, shell: Shell) -> str:
    """A word of a command, quoted only if it has to be."""
    return text if _BARE.match(text) else quote(text, shell)


def _inside(text: str, shell: Shell) -> str:
    """Text to put between double quotes."""
    if shell is Shell.powershell:
        return re.sub(r'([`$"“”„])', r"`\1", text)
    return re.sub(r'([$"\\]' + ("" if shell is Shell.fish else "|`") + ")", r"\\\1", text)


def beside_windows(shell: Shell, system: str = os.name) -> bool:
    """Whether a Unix shell is wanted from a prehole that runs on Windows: WSL or Git Bash."""
    return system == "nt" and shell in (Shell.bash, Shell.zsh, Shell.fish)


def program(shell: Shell, system: str = os.name) -> str:
    """What prehole is called in that shell: WSL only finds a Windows program by its .exe."""
    return "prehole.exe" if beside_windows(shell, system) else "prehole"


def set_all(slug: str, shell: Shell, native: Shell, system: str = os.name) -> str:
    """The one line that sets every variable; `native` is what `prehole env` picks by itself."""
    posix = (Shell.bash, Shell.zsh)
    same = shell is native or (shell in posix and native in posix)
    # from WSL the Windows prehole cannot see which shell asks, so it is always told
    same = same and not beside_windows(shell, system)
    env = f"{program(shell, system)} env {word(slug, shell)}"
    env += "" if same else f" --shell {shell}"
    if shell is Shell.fish:
        return f"{env} | source"
    if shell is Shell.powershell:
        return f"{env} | Out-String | Invoke-Expression"
    return f'eval "$({env})"'


def tool_line(template: str, shell: Shell) -> str:
    """A recipe's example, where $NAME is a variable, as this shell writes it."""
    if shell is not Shell.powershell and template.startswith("python "):
        template = "python3 " + template.removeprefix("python ")  # there may be no `python`
    return _REFERENCE.sub(lambda match: variable(match[1], shell), template)


def _ca_option(path: str, shell: Shell, system: str) -> str:
    """The curl words that make it trust the certificate at `path`."""
    if not path:
        return ""
    file = quote(path, shell)
    if beside_windows(shell, system):  # WSL knows C:\ as /mnt/c, Git Bash takes it as it is
        # asked for first: fish gives up on the whole line at an unknown command
        found = "command -v wslpath >/dev/null 2>&1"
        file = f'"$({found} && wslpath {file} || printf %s {file})"'
    option = f"--cacert {file} "
    if system == "nt" and shell is Shell.powershell:
        # Windows' own curl looks for a revocation list, which such a certificate has none of
        option += "--ssl-revoke-best-effort "
    return option


def curl_line(
    mode: str, header: str, shell: Shell, *, cacert: str = "", system: str = os.name
) -> str:
    """A first curl call, for a shell where the PREHOLE_ variables are set."""
    user, password, key, url = (
        variable(f"PREHOLE_{name}", shell) for name in ("USER", "PASSWORD", "KEY", "URL")
    )
    auth = {
        "basic": f'-u "{user}:{password}" ',
        "header": f'-H "{_inside(header, shell)}: {key}" ',
    }
    curl_name = "curl.exe" if shell is Shell.powershell else "curl"
    return f'{curl_name} {_ca_option(cacert, shell, system)}{auth.get(mode, "")}"{url}/"'


def exec_line(slug: str, words: Iterable[str], shell: Shell, system: str = os.name) -> str:
    """`prehole exec` of these words."""
    words = list(words)
    # as in tool_line, unless the program is run by Windows, which has `python`
    if words[:1] == ["python"] and shell is not Shell.powershell and system != "nt":
        words[0] = "python3"
    command = " ".join(word(w, shell) for w in words)
    return f"{program(shell, system)} exec {word(slug, shell)} -- {command}"


def curl_exec(
    slug: str,
    mode: str,
    header: str,
    shell: Shell,
    *,
    cacert: str = "",
    system: str = os.name,
) -> str:
    """The same curl call through `prehole exec`, with nothing to set first."""
    if shell is Shell.powershell:  # without double quotes, which it loses on the way
        user, password, key, url = (
            variable(f"PREHOLE_{name}", shell) for name in ("USER", "PASSWORD", "KEY", "URL")
        )
        header = re.sub("(['‘’‚‛])", r"\1\1", header)
        auth = {"basic": f"-u {user}:{password} ", "header": f"-H ('{header}: ' + {key}) "}
        inner = f"curl.exe {_ca_option(cacert, shell, system)}{auth.get(mode, '')}{url}/"
    else:  # sh reads the inner line, whatever shell the outer one is typed into
        inner = curl_line(mode, header, Shell.bash, cacert=cacert, system=system)
    return f"{program(shell, system)} exec {word(slug, shell)} -- {run_in(inner, shell)}"

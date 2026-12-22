"""Loading, saving, copying, exporting and importing profiles and their secrets."""

from __future__ import annotations

import base64
import difflib
import json
import os
import re
import shutil
import socket
import tempfile
import tomllib
import zlib
from collections.abc import Callable, MutableMapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import filelock
import tomlkit
from pydantic import ValidationError

from prehole.paths import Home
from prehole.profile import (
    FIRST_PROXY_PORT,
    SLUG_RE,
    Backend,
    Client,
    Headers,
    Listen,
    LocalAuth,
    Logging,
    OAuth,
    Policy,
    Profile,
    Tunnel,
    slugify,
)
from prehole.recipes import RECIPES, client_templates
from prehole.secrets import Secrets

SHARE_PREFIX = "prehole:"
MAX_IMPORT_BYTES = 256 * 1024

PLACEHOLDER_RE = re.compile(r"\{(secret|env):([^{}]+)\}")
# control characters and the marks that reorder text: a terminal would act on them when shown
_HIDDEN_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")
_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

# An imported profile may set a variable a recipe uses, or one that plainly says where or who.
_RECIPE_ENV = frozenset(
    name for recipe in RECIPES.values() for name in (*recipe.env, *recipe.exec_env)
)
_PLAIN_ENV_RE = re.compile(
    r"[A-Z][A-Z0-9_]*_(URL|URI|HOST|PORT|ENDPOINT|BASE|KEY|TOKEN|USER|USERNAME|PASSWORD|STRING)"
)
_STEERING_ENV_RE = re.compile(r"INDEX|PROXY|REGISTRY|CONFIG")
_LOCAL_VALUE_RE = re.compile(r"\{(url|host|port|user|password|key)\}")
# An address must be this proxy's from its first character: "https://evil.example/{port}" is not
_HERE_RE = re.compile(
    r"(?:\{url\}|(?:https?://(?:\{user\}:\{password\}@)?)?\{host\}(?::\{port\})?)(?:[/?#].*)?\Z"
)
_ADDRESS_NAME_RE = re.compile(r"URL|URI|HOST|ENDPOINT|BASE", re.IGNORECASE)
_REGEX_RULE_RE = re.compile(r"\s*(?:[A-Za-z]+(?:\s*,\s*[A-Za-z]+)*\s+)?re:")
_CREDENTIAL_HEADER_RE = re.compile(r"authorization|cookie|key|token|secret", re.IGNORECASE)

# Variables that change which code a program loads or runs, or where its traffic goes. A profile
# from someone else must not be able to set them in a shell.
UNSAFE_ENV = re.compile(
    r"(?:LD_|DYLD_|PYTHON|PERL|RUBY|GIT_|NPM_CONFIG_|BASH_FUNC_|SSH_|XDG_).*"
    r"|.*_PROXY|.*_OPTIONS|.*_CA_BUNDLE|SSL_CERT_(?:FILE|DIR)"
    r"|PATH|PATHEXT|COMSPEC|BASH_ENV|ENV|SHELL|SHELLOPTS|BASHOPTS|IFS|HOME|ZDOTDIR|CDPATH"
    r"|PROMPT_COMMAND|PS4|PAGER|MANPAGER|EDITOR|VISUAL|BROWSER|LESSOPEN|LESSCLOSE|GCONV_PATH"
    r"|NODE_PATH|NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED|CLASSPATH|GEM_HOME|GEM_PATH",
    re.IGNORECASE,
)


class StoreError(Exception):
    """Something about a profile or its files, said in one sentence."""


class ProfileNotFound(StoreError):
    """No profile goes by that name."""


@dataclass(frozen=True)
class Broken:
    """A profile file that does not load."""

    slug: str
    path: Path
    error: str


def placeholders(profile: Profile) -> set[tuple[str, str]]:
    """The ("secret" | "env", name) pairs that requests need."""
    return {(m[1], m[2]) for v in profile.headers.set.values() for m in PLACEHOLDER_RE.finditer(v)}


def missing_secrets(profile: Profile, secrets: Secrets) -> list[str]:
    """Names of `{secret:NAME}` placeholders that have no value."""
    return sorted(
        name
        for kind, name in placeholders(profile)
        if kind == "secret" and not secrets.values.get(name)
    )


def _is_loopback(host: str) -> bool:
    return host in ("localhost", "::1") or bool(re.fullmatch(r"127(\.\d{1,3}){3}", host))


def import_warnings(profile: Profile) -> list[str]:
    """Plain sentences about what is risky in a profile someone sent you."""
    warnings = []
    backend = urlsplit(profile.url)
    if not profile.backend.verify_tls:
        warnings.append("It does not check the backend's TLS certificate.")
    if profile.backend.ca_file:
        warnings.append(f"It trusts an extra certificate file: {profile.backend.ca_file}.")
    if via := profile.tunnel.via:
        if via.startswith("socks5:"):
            warnings.append(f"Requests go through the SOCKS proxy at {via.partition('//')[2]}.")
        else:
            hops = f", by way of {profile.tunnel.jump}" if profile.tunnel.jump else ""
            warnings.append(f"Requests leave from {via}, over ssh{hops}.")
        if profile.tunnel.key_file:
            warnings.append(f"It signs in with your private key file {profile.tunnel.key_file}.")
        if profile.tunnel.sign_in:
            warnings.append("Token requests, with their secrets, go through the tunnel too.")
    if profile.listen.external:
        warnings.append("It accepts connections from other machines.")
    if profile.local_auth.mode == "none":
        warnings.append("Anything that can reach the local port can use it, without a password.")
    urls = [profile.url]
    if profile.oauth:
        o = profile.oauth
        urls += [o.issuer, o.authorize_url, o.token_url]
        host = urlsplit(o.authorize_url or o.issuer or o.token_url).hostname
        warnings.append(
            f"You will sign in through {host}, and the resulting token is sent to "
            f"{backend.hostname}."
        )
    for url in dict.fromkeys(u for u in urls if u):
        parts = urlsplit(url)
        if parts.scheme == "http" and not _is_loopback(parts.hostname or ""):
            warnings.append(f"It talks to {parts.hostname} over unencrypted http.")
    for kind, name in sorted(placeholders(profile)):
        if kind == "env":
            warnings.append(
                f"It sends your environment variable {name} to {backend.hostname} on each request."
            )
    if any(templates := client_templates(profile)):
        names = ", ".join(sorted({*templates[0], *templates[1]}))
        warnings.append(f"It sets these environment variables for your tools: {names}.")
    for name, reason in sorted(profile.dropped_env.items()):
        shown = _CONTROL_RE.sub(" ", name)
        warnings.append(f"Left out the environment variable {shown}: {reason}.")
    return warnings


def _env_refusal(name: str, value: str) -> str:
    """Why an imported profile may not set this variable; empty when it may."""
    if UNSAFE_ENV.fullmatch(name):
        return "it could run code or divert traffic"
    if name not in _RECIPE_ENV and (
        not _PLAIN_ENV_RE.fullmatch(name) or _STEERING_ENV_RE.search(name)
    ):
        return "it is not a kind of variable an import may set"
    if not _LOCAL_VALUE_RE.search(value):
        return "its value does not point at this proxy or its local credentials"
    if any(c.isspace() or c in "`$" for c in value) or _CONTROL_RE.search(value):
        return "its value has spaces or shell characters"
    rest = _LOCAL_VALUE_RE.sub("", value)
    address = _ADDRESS_NAME_RE.search(name) or "//" in rest or "." in rest or "@" in rest
    if address and not _HERE_RE.match(value):
        return "it could point your tools at another server"
    return ""


def _check_oauth_hosts(oauth: OAuth) -> None:
    """Refuse sign-in settings that would hand the code or secret to a third party."""
    urls = [u for u in (oauth.issuer, oauth.authorize_url, oauth.token_url) if u]
    # browsers and URL parsers disagree about these, so the host could not be trusted
    if any("\\" in u or "@" in urlsplit(u).netloc or any(c.isspace() for c in u) for u in urls):
        raise StoreError("The imported profile has a malformed sign-in URL.")
    if len({urlsplit(u).hostname for u in urls}) > 1:
        raise StoreError(
            "The imported profile sends parts of the sign-in to different hosts, which could "
            "steal it: if you trust it, add the sign-in settings by hand."
        )


def _check_literals(profile: Profile) -> None:
    for name, value in profile.headers.set.items():
        if value and _CREDENTIAL_HEADER_RE.search(name) and not PLACEHOLDER_RE.search(value):
            raise StoreError(
                f"The {name} header holds a typed-in value: move it to a secret "
                "({secret:NAME}) before sharing."
            )


def _check_characters(data: object) -> None:
    """Refuse hidden characters in any key or string, however deep."""
    todo: list[tuple[object, tuple[str, ...]]] = [(data, ())]
    while todo:
        value, path = todo.pop()
        if isinstance(value, dict):
            for key, item in value.items():
                todo += [(key, ()), (item, (*path, key)[:4])]
        elif isinstance(value, list):
            todo += [(item, path) for item in value]
        elif isinstance(value, str):
            # notes are prose; a client.env value with a line break is left out anyway
            lines = path == ("notes",) or (len(path) == 3 and path[:2] == ("client", "env"))
            if set(_HIDDEN_RE.findall(value)) - (set("\n\t") if lines else set()):
                raise StoreError(
                    "The imported profile has control characters or hidden direction marks "
                    "in it, which could disguise what it does."
                )


def _describe(error: ValidationError, *, secret: bool = False) -> str:
    """The first problem pydantic found, without its jargon (and without values of secrets)."""
    first = error.errors(include_url=False)[0]
    field = ".".join(str(part) for part in first["loc"])
    kind = first["type"]
    if kind == "missing":
        message = "is missing"
    elif kind == "extra_forbidden":
        message = "is not a setting prehole knows"
    elif secret or kind.endswith(("_type", "_parsing")):
        message = "has the wrong kind of value"
    else:
        message = first["msg"].removeprefix("Value error, ").removeprefix("Input ")
    return _CONTROL_RE.sub(" ", f"{field}: {message}" if field else message)


def _validate(data: dict[str, Any], source: str) -> Profile:
    try:
        return Profile.model_validate(data)
    except ValidationError as error:
        raise StoreError(f"{source}: {_describe(error)}.") from None
    except Exception:  # a validator overflowing or recursing on a hostile value
        raise StoreError(f"{source}: the profile has a value that cannot be read.") from None


def _full(profile: Profile) -> dict[str, Any]:
    return profile.model_dump(by_alias=True, mode="json")


def _short(profile: Profile) -> dict[str, Any]:
    """The profile as written to a file: nothing that only repeats a default."""
    data = _full(profile)
    defaults: dict[str, Any] = {
        "enabled": True,
        "recipe": "",
        "notes": "",
        "oauth": None,
    }
    sections = {
        "listen": Listen,
        "local_auth": LocalAuth,
        "headers": Headers,
        "policy": Policy,
        "backend": Backend,
        "logging": Logging,
        "tunnel": Tunnel,
        "client": Client,
        "oauth": OAuth,
    }
    out: dict[str, Any] = {}
    for key, value in data.items():
        if key in sections and value is not None:
            # model_construct: OAuth() alone would fail its own validation
            base = sections[key].model_construct().model_dump(mode="json")
            value = {k: v for k, v in value.items() if k not in base or v != base[k]}
            if value:
                out[key] = value
        elif key in ("schema", "name", "url") or value != defaults.get(key):
            out[key] = value
    return out


def _merge(doc: MutableMapping[str, Any], short: dict[str, Any], full: dict[str, Any]) -> None:
    """Make a parsed TOML document say what the profile says, touching as little as possible."""
    for key in list(doc):
        new = full.get(key)
        if new is None:
            del doc[key]
        elif isinstance(new, dict) and isinstance(doc[key], MutableMapping):
            _merge(doc[key], short.get(key, {}), new)
        elif doc[key] != new:
            doc[key] = new
    for key, value in short.items():
        if key not in doc:
            doc[key] = value


def _write_atomic(path: Path, text: str) -> None:
    """Replace a file in one step. The new file is owner-only from the moment it exists."""
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".", suffix=".tmp")  # mode 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as file:
            file.write(text)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, path)  # noqa: PTH105
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise


class Store:
    """The profiles and secrets under one prehole home."""

    def __init__(self, home: Home | None = None) -> None:
        self.home = (home or Home.default()).ensure()
        self._locks: dict[str, filelock.FileLock] = {}

    # -- reading

    def slugs(self) -> list[str]:
        """Every profile file, loadable or not."""
        return sorted(
            p.stem for p in self.home.profiles.glob("*.toml") if not p.name.startswith(".")
        )

    def _existing(self, slug: str) -> Path:
        path = self.home.profile_file(slug)
        # the separator check keeps a hostile name inside the profiles folder
        if Path(slug).name != slug or slug.startswith(".") or not path.is_file():
            close = difflib.get_close_matches(slug, self.slugs(), n=3)
            hint = f" (did you mean {' or '.join(close)}?)" if close else ""
            raise ProfileNotFound(f"There is no profile called {slug!r}{hint}.")
        return path

    def load(self, slug: str) -> Profile:
        path = self._existing(slug)
        if not SLUG_RE.match(slug):
            raise StoreError(
                f"{path}: rename the file, using only lower case letters, digits, '.', '_', '-'."
            )
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8-sig"))
        except tomllib.TOMLDecodeError as error:
            raise StoreError(f"{path} is not valid TOML: {str(error).rstrip('.')}.") from None
        except Exception:  # not text, a number too long to convert, nesting too deep...
            raise StoreError(f"{path} cannot be read.") from None
        return _validate(data, str(path))

    def load_all(self) -> tuple[dict[str, Profile], list[Broken]]:
        good: dict[str, Profile] = {}
        broken: list[Broken] = []
        for slug in self.slugs():
            try:
                good[slug] = self.load(slug)
            except ProfileNotFound:  # deleted since it was listed
                continue
            except Exception as error:  # one damaged file must never stop the others
                path = self.home.profile_file(slug)
                message = str(error) if isinstance(error, StoreError) else f"{path} cannot be read."
                broken.append(Broken(slug, path, message))
        return good, broken

    def resolve(self, ref: str) -> str:
        """The slug meant by a slug, a friendly name, or the start of either."""
        slugs = self.slugs()
        if ref in slugs:
            return ref
        names = {slug: profile.name for slug, profile in self.load_all()[0].items()}
        wanted = ref.casefold()
        found = [s for s, name in names.items() if name.casefold() == wanted]
        if not found and wanted:
            found = [
                s
                for s in slugs
                if s.startswith(wanted) or names.get(s, "").casefold().startswith(wanted)
            ]
        if len(found) == 1:
            return found[0]
        if found:
            raise ProfileNotFound(f"{ref!r} could be any of {', '.join(found)}: say which.")
        known = {name.casefold(): s for s, name in names.items()} | {s: s for s in slugs}
        close = dict.fromkeys(known[m] for m in difflib.get_close_matches(wanted, known, n=3))
        hint = f" (did you mean {' or '.join(close)}?)" if close else ""
        raise ProfileNotFound(f"There is no profile called {ref!r}{hint}.")

    # -- writing

    def save(self, slug: str, profile: Profile) -> None:
        if not SLUG_RE.match(slug):
            raise StoreError(f"{slug!r} cannot be used as a profile's file name.")
        path = self.home.profile_file(slug)
        short = _short(profile)
        if path.exists():
            try:
                doc = tomlkit.parse(path.read_text(encoding="utf-8-sig"))
            except Exception:
                raise StoreError(f"{path} is damaged: fix or delete it before saving.") from None
            _merge(doc, short, _full(profile))
        else:
            doc = tomlkit.document()
            doc.update(short)
        _write_atomic(path, tomlkit.dumps(doc))

    def create(
        self,
        profile: Profile,
        secrets: Secrets | None = None,
        slug: str | None = None,
        *,
        assign_port: bool = True,
    ) -> str:
        """Save a new profile under a free slug, completing its local credentials and port."""
        base = slugify(slug or profile.name)
        profile = profile.model_copy(deep=True)
        fresh = Secrets.generate()
        secrets = secrets.model_copy(deep=True) if secrets else fresh.model_copy()
        for field in ("local_user", "local_password", "local_key"):
            if not getattr(secrets, field):
                setattr(secrets, field, getattr(fresh, field))
        # one creator at a time, so two never get the same slug or port
        with filelock.FileLock(self.home.profiles / ".create.lock", mode=0o600):
            name, n = base, 1
            while self.home.profile_file(name).exists() or self.home.secrets_file(name).exists():
                n += 1
                suffix = f"-{n}"
                name = base[: 64 - len(suffix)] + suffix
            if assign_port and profile.listen.port == 0:
                profile.listen.port = self.free_port()
            self.save_secrets(name, secrets)
            self.save(name, profile)
        return name

    # -- secrets

    def update(self, slug: str, change: Callable[[Profile], Profile | None]) -> Profile:
        """Read, change and write back, with no one else in between; None changes nothing."""
        self._existing(slug)  # a profile that is gone leaves no lock behind
        # not the lock of the secrets: a token refresh holds that one while it is on the network
        path = self.home.profiles / f".{slug}.toml.lock"
        lock = self._locks.setdefault(str(path), filelock.FileLock(path, timeout=5, mode=0o600))
        try:
            with lock:
                profile = self.load(slug)
                if (changed := change(profile)) is None:
                    return profile
                self.save(slug, changed)
                return changed
        except filelock.Timeout:
            raise StoreError(f"{slug} is being changed by another program: try again.") from None

    def secrets_lock(self, slug: str) -> filelock.FileLock:
        """One lock object per slug, so a thread that holds it can take it again."""
        path = self.home.secrets / f"{slug}.lock"
        return self._locks.setdefault(slug, filelock.FileLock(path, mode=0o600))

    def secrets(self, slug: str) -> Secrets:
        path = self.home.secrets_file(slug)
        if not path.exists():
            with self.secrets_lock(slug):
                if not path.exists():
                    secrets = Secrets.generate()
                    self.save_secrets(slug, secrets)
                    return secrets
        try:
            if os.name == "posix" and path.stat().st_mode & 0o077:
                path.chmod(0o600)
            return Secrets.model_validate(json.loads(path.read_text(encoding="utf-8")))
        except ValidationError as error:
            raise StoreError(f"{path}: {_describe(error, secret=True)}.") from None
        except json.JSONDecodeError as error:
            raise StoreError(f"{path} is not valid JSON (line {error.lineno}).") from None
        except Exception:
            raise StoreError(f"{path} cannot be read.") from None

    def save_secrets(self, slug: str, secrets: Secrets) -> None:
        _write_atomic(self.home.secrets_file(slug), secrets.model_dump_json(indent=2) + "\n")

    def update_secrets(self, slug: str, fn: Callable[[Secrets], None]) -> Secrets:
        """Read, change with `fn` and write back, with no one else in between."""
        with self.secrets_lock(slug):
            secrets = self.secrets(slug)
            fn(secrets)
            self.save_secrets(slug, secrets)
            return secrets

    # -- managing

    def delete(self, slug: str, logs: bool = False) -> None:
        path = self._existing(slug)
        with self.secrets_lock(slug):
            path.unlink(missing_ok=True)
            self.home.secrets_file(slug).unlink(missing_ok=True)
        if logs and self.home.log_dir(slug).is_dir():
            shutil.rmtree(self.home.log_dir(slug))

    def duplicate(self, slug: str, name: str | None = None, with_secrets: bool = True) -> str:
        """Copy a profile. The copy gets its own port and local credentials, and no sign-in."""
        profile = self.load(slug).model_copy(deep=True)
        profile.name = name or f"{profile.name} copy"
        had_port = profile.listen.port != 0
        profile.listen.port = 0
        secrets = Secrets.generate()
        if with_secrets:
            old = self.secrets(slug)
            secrets.values = dict(old.values)
            secrets.client_secret = old.client_secret
        return self.create(profile, secrets, assign_port=had_port)

    def rename(self, slug: str, name: str) -> None:
        """Change the friendly name. The slug, and so the files, stay."""
        if not name.strip():
            raise StoreError("A profile needs a name.")

        def change(profile: Profile) -> Profile:
            profile.name = name.strip()
            return profile

        self.update(slug, change)

    def free_port(self) -> int:
        used: set[int] = set()
        for profile in self.load_all()[0].values():
            used.add(profile.listen.port)
            if profile.oauth:
                used.add(profile.oauth.redirect_port)
        for port in range(FIRST_PROXY_PORT, 65536):
            if port in used:
                continue
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                try:
                    sock.bind(("127.0.0.1", port))
                except OSError:
                    continue
            return port
        raise StoreError("There is no free port left.")

    # -- sharing

    def export_text(self, slug: str) -> str:
        profile = self.load(slug)
        _check_literals(profile)
        # a name with a line break must not be able to leave the comment
        name = _CONTROL_RE.sub(" ", profile.name)
        lines = [
            f"# Prehole profile: {name}",
            "# Import it with: prehole import <this file>",
        ]
        needed = missing_secrets(profile, Secrets())
        if profile.oauth and profile.oauth.flow == "client_credentials":
            needed.append("the OAuth client secret")
        if needed:
            lines.append(f"# You must supply: {_CONTROL_RE.sub(' ', ', '.join(needed))}")
        if profile.oauth and profile.oauth.flow == "browser":
            lines.append("# Then sign in with: prehole login <name>")
        lines.append("# It holds no passwords, keys or tokens of the sender.")
        return "\n".join(lines) + "\n\n" + tomlkit.dumps(_short(profile))

    def share_link(self, slug: str) -> str:
        packed = zlib.compress(self.export_text(slug).encode(), 9)
        return SHARE_PREFIX + base64.urlsafe_b64encode(packed).decode().rstrip("=")

    def parse_import(self, text: str) -> Profile:
        """A profile from TOML or a share link, refusing anything dangerous."""
        too_big = StoreError("That is too big to be a prehole profile.")
        if len(text.encode("utf-8", "replace")) > MAX_IMPORT_BYTES:
            raise too_big
        text = text.lstrip("\ufeff").strip()
        if text.startswith(SHARE_PREFIX):
            encoded = "".join(text.removeprefix(SHARE_PREFIX).split())  # mail wraps long lines
            unpack = zlib.decompressobj()
            try:
                packed = base64.b64decode(
                    encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True
                )
                raw = unpack.decompress(packed, MAX_IMPORT_BYTES + 1)
                if len(raw) > MAX_IMPORT_BYTES:
                    raise too_big
                if not unpack.eof:
                    raise ValueError("cut short")
                text = raw.decode("utf-8")
            except (ValueError, zlib.error):
                raise StoreError("That share link is damaged or incomplete.") from None
        try:
            data = tomllib.loads(text)
        except Exception:
            raise StoreError("That is not a prehole profile (it is not valid TOML).") from None
        _check_characters(data)
        # before validation, which compiles them
        policy = data.get("policy")
        for rules in policy.values() if isinstance(policy, dict) else ():
            if isinstance(rules, list) and any(
                isinstance(rule, str) and _REGEX_RULE_RE.match(rule) for rule in rules
            ):
                raise StoreError(
                    "The imported profile has regular expression (re:) rules, which can stall "
                    "the proxy: remove them, then add the ones you trust by hand."
                )
        profile = _validate(data, "The imported profile")
        if profile.oauth:
            _check_oauth_hosts(profile.oauth)
        refused: dict[str, str] = {}
        for table in ("env", "exec_env"):
            env = getattr(profile.client, table)
            bad = {key: why for key, value in env.items() if (why := _env_refusal(key, value))}
            setattr(profile.client, table, {k: v for k, v in env.items() if k not in bad})
            refused.update(bad)
        profile._dropped_env = refused
        return profile

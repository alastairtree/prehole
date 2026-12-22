"""Where prehole keeps things. Everything lives under one folder, `~/.prehole` by default."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Home:
    """The prehole home folder. `profiles/` is safe to share; `secrets/` never is."""

    root: Path

    @classmethod
    def default(cls) -> Home:
        override = os.environ.get("PREHOLE_HOME")
        return cls(Path(override).expanduser() if override else Path.home() / ".prehole")

    @property
    def profiles(self) -> Path:
        return self.root / "profiles"

    @property
    def secrets(self) -> Path:
        return self.root / "secrets"

    @property
    def logs(self) -> Path:
        return self.root / "logs"

    @property
    def certs(self) -> Path:
        return self.root / "certs"

    @property
    def run(self) -> Path:
        return self.root / "run"

    def profile_file(self, slug: str) -> Path:
        return self.profiles / f"{slug}.toml"

    def secrets_file(self, slug: str) -> Path:
        return self.secrets / f"{slug}.json"

    def log_dir(self, slug: str) -> Path:
        return self.logs / slug

    def run_file(self, slug: str) -> Path:
        return self.run / f"{slug}.json"

    def ensure(self) -> Home:
        """Create the folders. Only the owner can open them (a no-op on Windows)."""
        for folder in (
            self.root,
            self.profiles,
            self.secrets,
            self.logs,
            self.certs,
            self.run,
        ):
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            if os.name == "posix":
                folder.chmod(0o700)
        return self

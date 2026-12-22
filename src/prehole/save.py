"""Writing a body to a file: a safe name for it, and never half a file or one lost."""

from __future__ import annotations

import contextlib
import os
import re
import tempfile
from pathlib import Path
from types import TracebackType
from typing import Self
from urllib.parse import unquote

_LONGEST = 60
_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {f"{n}{i}" for n in ("COM", "LPT") for i in range(10)}
_EXTENSIONS = {
    "application/json": ".json",
    "application/x-ndjson": ".ndjson",
    "application/xml": ".xml",
    "text/xml": ".xml",
    "text/html": ".html",
    "text/plain": ".txt",
    "text/csv": ".csv",
    "text/css": ".css",
    "text/markdown": ".md",
    "text/javascript": ".js",
    "application/javascript": ".js",
    "application/yaml": ".yaml",
    "application/pdf": ".pdf",
    "application/zip": ".zip",
    "application/gzip": ".gz",
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/gif": ".gif",
    "image/webp": ".webp",
    "image/svg+xml": ".svg",
}


def extension(content_type: str) -> str:
    """The extension a content type calls for, or "" when it does not say."""
    mime = content_type.partition(";")[0].strip().lower()
    if found := _EXTENSIONS.get(mime):
        return found
    suffix = mime.rpartition("+")[2] if "+" in mime else ""
    return f".{suffix}" if suffix in ("json", "xml") else ""


def suggested_name(target: str, content_type: str, fallback: str = "response") -> str:
    """A file name from a request's path, which comes from outside and is not trusted."""
    path = target.partition("?")[0].partition("#")[0].rstrip("/")
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", unquote(path.rpartition("/")[2])).strip("-.")
    suffix = extension(content_type)
    if not suffix:
        own = re.search(r"\.[A-Za-z0-9]{1,8}$", stem)
        suffix = own[0] if own else ".bin"
    if stem.lower().endswith(suffix.lower()):
        stem = stem[: -len(suffix)]
    stem = stem.strip("-.") or fallback
    if stem.partition(".")[0].upper() in _RESERVED:  # Windows takes these for devices
        stem = f"_{stem}"
    return f"{stem[: _LONGEST - len(suffix)].rstrip('-.')}{suffix}"


def free_path(folder: Path, name: str) -> Path:
    """`folder/name`, or with a number before the extension until nothing is there."""
    stem, dot, suffix = name.rpartition(".")
    if not dot:
        stem, suffix = name, ""
    path, number = folder / name, 1
    while os.path.lexists(path):
        number += 1
        tail = f"-{number}{dot}{suffix}"
        path = folder / f"{stem[: _LONGEST - len(tail)]}{tail}"
    return path


def default_folder(home: Path) -> Path:
    downloads = home / "Downloads"
    return downloads if downloads.is_dir() else home


class Draft:
    """A file being written beside where it is to go, readable by its owner only.

    Nothing is at `path` until `keep` moves it there, and leaving the block without that removes it.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        handle, part = tempfile.mkstemp(dir=path.parent, prefix=".prehole-", suffix=".part")
        self._part = Path(part)
        self._file = os.fdopen(handle, "wb")

    def write(self, data: bytes) -> None:
        self._file.write(data)

    def keep(self, *, overwrite: bool = False) -> None:
        """Move it to its place. FileExistsError if something is there and may not be lost."""
        self._file.close()
        if not overwrite:
            try:
                os.link(self._part, self.path)  # unlike a rename, never replaces
            except FileExistsError:
                raise
            except OSError:  # a file system without links
                if os.path.lexists(self.path):
                    raise FileExistsError(17, "File exists", str(self.path)) from None
            else:
                self._part.unlink()
                return
        self._part.replace(self.path)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        try:
            with contextlib.suppress(OSError):  # a full disk fails this too
                self._file.close()
        finally:
            with contextlib.suppress(FileNotFoundError):
                self._part.unlink()

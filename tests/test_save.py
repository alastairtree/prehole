"""File names made from what a stranger sends, and files that are written whole or not at all."""

from __future__ import annotations

import stat
import sys
from pathlib import Path

import pytest

from prehole.save import Draft, default_folder, free_path, suggested_name


def names_in(folder: Path) -> list[str]:
    return [p.name for p in folder.iterdir()]


@pytest.mark.parametrize(
    ("target", "content_type", "name"),
    [
        ("/api/reports-2026-W51", "application/json; charset=utf-8", "reports-2026-W51.json"),
        ("/api/report.json?x=/etc", "application/json", "report.json"),
        ("/a/problem", "application/problem+json", "problem.json"),
        ("/files/photo.PNG", "application/octet-stream", "photo.PNG"),
        ("/x/", "text/csv", "x.csv"),
        ("/", "text/html", "response.html"),
        ("", "", "response.bin"),
        ("/..", "", "response.bin"),
        ("/%2e%2e%2f%2e%2e%2fetc%2fpasswd", "", "etc-passwd.bin"),
        ("/.bashrc", "text/plain", "bashrc.txt"),
        ("/a b;rm -rf $HOME", "", "a-b-rm--rf-HOME.bin"),
        ("/CON", "application/json", "_CON.json"),
        ("/lpt1.data", "application/json", "_lpt1.data.json"),
        ("/%00%0a\x1b", "", "response.bin"),
    ],
)
def test_the_name_is_safe(target, content_type, name):
    assert suggested_name(target, content_type) == name


def test_a_long_name_is_cut():
    name = suggested_name("/" + "a" * 500, "application/json")
    assert len(name) == 60 and name.endswith(".json")


def test_a_free_name_is_found(tmp_path):
    assert free_path(tmp_path, "r.json") == tmp_path / "r.json"
    (tmp_path / "r.json").write_text("x")
    (tmp_path / "r-2.json").write_text("x")
    assert free_path(tmp_path, "r.json") == tmp_path / "r-3.json"


def test_downloads_if_there_is_one(tmp_path):
    assert default_folder(tmp_path) == tmp_path
    (tmp_path / "Downloads").mkdir()
    assert default_folder(tmp_path) == tmp_path / "Downloads"


def test_a_draft_is_moved_into_place(tmp_path):
    with Draft(tmp_path / "out") as draft:
        draft.write(b"\x00\xff")
        assert not (tmp_path / "out").exists()
        draft.keep()
    assert (tmp_path / "out").read_bytes() == b"\x00\xff"
    assert names_in(tmp_path) == ["out"]


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no file modes")
def test_a_saved_file_is_the_owners_alone(tmp_path):
    with Draft(tmp_path / "out") as draft:
        draft.keep()
    assert stat.S_IMODE((tmp_path / "out").stat().st_mode) == 0o600


def test_nothing_is_overwritten_unasked(tmp_path):
    target = tmp_path / "out"
    target.write_bytes(b"mine")
    with Draft(target) as draft:
        draft.write(b"new")
        with pytest.raises(FileExistsError):
            draft.keep()
    assert target.read_bytes() == b"mine" and names_in(tmp_path) == ["out"]
    with Draft(target) as draft:
        draft.write(b"new")
        draft.keep(overwrite=True)
    assert target.read_bytes() == b"new"


def test_an_unfinished_draft_is_removed(tmp_path):
    with pytest.raises(RuntimeError), Draft(tmp_path / "out") as draft:
        draft.write(b"half")
        raise RuntimeError
    assert names_in(tmp_path) == []


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs a disk that is always full")
def test_a_full_disk_leaves_nothing_behind(tmp_path):
    with pytest.raises(OSError, match="No space"), Draft(tmp_path / "out") as draft:
        draft._file.close()
        draft._file = Path("/dev/full").open("wb")  # noqa: SIM115
        draft.write(b"small enough to wait in the buffer")
        draft.keep()
    assert names_in(tmp_path) == []

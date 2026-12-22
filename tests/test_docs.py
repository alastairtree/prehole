"""The docs keep up with the code."""

import re
from pathlib import Path

from pydantic import BaseModel

from prehole.profile import DEFAULT_LOGIN_PORT, Profile
from prehole.tui.settings import GROUPS, anchor_of, section_of

DOCS = Path(__file__).parent.parent / "docs"


def test_every_setting_is_documented():
    page = (DOCS / "reference" / "configuration.md").read_text(encoding="utf-8")
    documented = set(re.findall(r"`(\w+)`", "\n".join(re.findall(r"^\| (`.+?) \|", page, re.M))))
    missing = []
    for name, field in Profile.model_fields.items():
        if name in ("schema_version", "client"):
            continue
        section = next(
            (
                t
                for t in (field.annotation, *getattr(field.annotation, "__args__", ()))
                if isinstance(t, type) and issubclass(t, BaseModel)
            ),
            None,
        )
        names = section.model_fields if section else {name: field}
        missing += [f"{name}.{key}" for key in names if key not in documented]
    assert not missing


def test_the_login_port_is_documented():
    uri = f"http://127.0.0.1:{DEFAULT_LOGIN_PORT}/callback"
    for page in ("guides/single-sign-on.md", "guides/prefect.md", "reference/configuration.md"):
        assert uri in (DOCS / page).read_text(encoding="utf-8")


def _sections() -> dict[str, list[str]]:
    """Every table of the profile file with its keys, "" for the top level."""
    found: dict[str, list[str]] = {"": []}
    for name, field in Profile.model_fields.items():
        options = (field.annotation, *getattr(field.annotation, "__args__", ()))
        model = next((t for t in options if isinstance(t, type) and issubclass(t, BaseModel)), None)
        if model:
            found[name] = list(model.model_fields)
        elif name != "schema_version":
            found[""].append(name)
    return found


def _rows() -> tuple[str, dict[str, str]]:
    """The configuration page, and its table rows by anchor."""
    page = (DOCS / "reference" / "configuration.md").read_text(encoding="utf-8")
    return page, {
        match[1]: line
        for line in page.splitlines()
        if line.startswith("| ") and (match := re.search(r"\{ #([\w-]+) \}", line))
    }


def test_every_key_has_a_row_and_an_anchor():
    _, rows = _rows()
    for section, keys in _sections().items():
        for key in keys:
            path = f"{section}.{key}" if section else key
            assert f"`{key}`" in rows.get(anchor_of(path), ""), path


def test_the_settings_tab_and_the_docs_lead_to_each_other():
    page, rows = _rows()
    for _, group in GROUPS:
        for setting in group:
            row = rows.get(anchor_of(setting.path))
            assert row, f"the app opens #{anchor_of(setting.path)}, which no row has"
            assert setting.label in row.split("|")[3], setting.path
            section = anchor_of(section_of(setting.path))
            assert re.search(rf"^## .*\{{ #{section} \}}$", page, re.M), section

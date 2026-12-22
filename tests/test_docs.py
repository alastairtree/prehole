"""The docs keep up with the code."""

import re
from pathlib import Path

from pydantic import BaseModel

from prehole.profile import DEFAULT_LOGIN_PORT, Profile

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
    for page in ("guides/prefect.md", "reference/configuration.md"):
        assert uri in (DOCS / page).read_text(encoding="utf-8")

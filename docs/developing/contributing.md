# Working on prehole

```bash
git clone https://github.com/alastairtree/prehole
cd prehole
uv sync
uv run prehole
```

`PREHOLE_HOME=/tmp/hole uv run prehole` keeps your own proxies out of it.

## Before a pull request

```bash
uv run ruff check . && uv run ruff format --check . && uv run ty check src && uv run pytest -n 4
```

CI runs the same on Linux, macOS and Windows, for every Python from 3.11 to 3.15.
[How it is designed](design.md) has the module map and the rules, and [Terminal UI design](tui.md) the look.

The docs, with live reload:

```bash
uv run --only-group docs mkdocs serve
```

The screenshots and the demo come from the real app:

```bash
uv run python scripts/shoot.py shots docs/assets/shots
uv run python scripts/shoot.py demo docs/assets/demo.webp
```

## Trying a version that is not released

Releases are [on PyPI](https://pypi.org/project/prehole/). What is not there yet installs from GitHub.
The main branch:

```bash
uv tool install --force git+https://github.com/alastairtree/prehole
```

A branch:

```bash
uv tool install --force git+https://github.com/alastairtree/prehole@my-branch
```

A pull request, by its number:

```bash
uv tool install --force git+https://github.com/alastairtree/prehole@refs/pull/42/head
```

Or run it once, without installing anything:

```bash
uvx --from git+https://github.com/alastairtree/prehole@refs/pull/42/head prehole
```

Back to the released version:

```bash
uv tool install --force prehole@latest
```

Profiles are shared between versions. An older prehole refuses a file with settings it does not know,
and says so. Set `PREHOLE_HOME` to try a new one apart from your own.

## Releasing

Merge a pull request that changes `version` in `pyproject.toml` and has a section for it in
`CHANGELOG.md`. The *Release* workflow runs CI again, publishes to PyPI, tags the commit, makes the
GitHub release from the changelog, and publishes these docs. PyPI trusts the workflow (`release.yml`, environment
`pypi`), so there is no token to look after.

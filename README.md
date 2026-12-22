# prehole

**Local API proxies that handle the hard auth, show you every call, and keep tools on a short leash.**

[![CI](https://github.com/alastairtree/prehole/actions/workflows/ci.yml/badge.svg)](https://github.com/alastairtree/prehole/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/prehole)](https://pypi.org/project/prehole/)
[Documentation](https://alastairtree.github.io/prehole/) ·
[Quick start](https://alastairtree.github.io/prehole/quick-start/) ·
[Changelog](https://github.com/alastairtree/prehole/blob/main/CHANGELOG.md)

![Requests from three tools falling down the hole, then one of them up close](https://raw.githubusercontent.com/alastairtree/prehole/main/docs/assets/demo.webp)

Point a tool at `http://127.0.0.1:7735` instead of at the real API. Prehole signs in, keeps the token
fresh, and passes the request on. The tool never sees a credential worth stealing.

```bash
uv tool install prehole
```

Then run `prehole` and follow the hole down, or do the same in three lines:

```console
$ prehole add https://platform.example.org/pipelines --recipe prefect --name prefect
$ prehole login prefect
$ prehole exec prefect -- prefect work-pool ls
```

## What it is good for

- **Tools that cannot do OAuth.** Prehole does the browser sign-in once and renews tokens before
  they expire. That is how the stock
  [Prefect CLI works behind single sign-on](https://alastairtree.github.io/prehole/guides/prefect/).
- **Seeing what a tool really does.** Every call of a CLI, an SDK or an AI agent, live or afterwards,
  in formats other tools read (combined log format, HAR).
- **Saying no.** Read-only with one switch, allow and deny lists by path. A refused request never
  leaves your machine.
- **Keeping keys to yourself.** API keys go in at prehole and stay there. The tool gets a throwaway
  password for a local port.

Runs on Linux, macOS and Windows, with Python 3.11 to 3.15, and serves
[WSL and dev containers](https://alastairtree.github.io/prehole/guides/wsl-and-containers/) from one place.

Each backend is one small TOML file without secrets, so you can send it to a friend.

## Developing

```bash
uv sync
uv run pytest -n 4
uv run ruff check . && uv run ruff format --check . && uv run ty check src
```

[Working on prehole](https://alastairtree.github.io/prehole/developing/contributing/) covers the rest,
unreleased versions included. BSD 3-Clause.

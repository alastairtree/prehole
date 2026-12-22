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

Then run `prehole` and follow the hole down. Or, for an API behind your company's single sign-on that an AI agent may
read but not change, three lines:

```bash
prehole add https://api.example.com --recipe oidc --name reports --read-only
prehole login reports
prehole exec reports -- claude "What changed in this week's report?"
```

You sign in once, with your browser. The agent gets a local address and a throwaway password. `GET` goes through, `DELETE`
never leaves your machine, and you can watch every call.

## What it is good for

- **APIs behind single sign-on.** Prehole signs in with OpenID Connect (Keycloak, Entra ID, Okta, ...) and renews tokens
  before they expire, for [tools that cannot do that themselves](https://alastairtree.github.io/prehole/guides/single-sign-on/).
- **AI agents you half trust.** [Give one an address instead of a key](https://alastairtree.github.io/prehole/guides/ai-agents/), read-only.
- **Seeing what a tool really does.** Every call of a CLI, an SDK or an AI agent, live or afterwards,
  in formats other tools read (combined log format, HAR).
- **Saying no.** Read-only with one switch, allow and deny lists by path. A refused request never
  leaves your machine.
- **Keeping keys to yourself.** API keys go in at prehole and stay there. The tool gets a throwaway
  password for a local port.

Runs on Linux, macOS and Windows, with Python 3.11 to 3.15, and serves
[WSL and dev containers](https://alastairtree.github.io/prehole/guides/wsl-and-containers/) from one place.

## More of it

- **[GitHub, OpenAI, Anthropic](https://alastairtree.github.io/prehole/guides/tools/).** Recipes for their CLIs and SDKs, `gh`
  included: `prehole exec github -- gh pr list -R cli/cli`.
- **[Share a proxy](https://alastairtree.github.io/prehole/guides/sharing/).** A link holds the address, the sign-in and the rules,
  and none of your secrets. Your friend has it working in a minute, signed in as themselves.
- **[Through an ssh tunnel](https://alastairtree.github.io/prehole/guides/ssh-tunnel/).** Send requests from another machine:
  `--via me@server`.
- **[Prefect behind single sign-on](https://alastairtree.github.io/prehole/guides/prefect/).** The stock Prefect CLI, which can only
  send a fixed password, against a server that wants a fresh token.

## Developing

```bash
uv sync
uv run pytest -n 4
uv run ruff check . && uv run ruff format --check . && uv run ty check src
```

[Working on prehole](https://alastairtree.github.io/prehole/developing/contributing/) covers the rest,
unreleased versions included. BSD 3-Clause.

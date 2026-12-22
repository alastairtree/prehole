# Quick start

You need [uv](https://docs.astral.sh/uv/). It brings its own Python. Prehole runs on Linux, macOS and
Windows, with Python 3.11 to 3.15.

## 1. Install

```bash
uv tool install prehole
```

To try it without installing anything: `uvx prehole`. To upgrade later: `uv tool upgrade prehole`.

## 2. Dig the first hole

```bash
prehole
```

The first start walks you through it: what you are connecting to, its address, how it wants to be
signed in to (prehole usually finds that out itself), and how much a tool may do. ++enter++ all the
way through is a sensible answer.

Prefer one line? This is an API behind single sign-on, for reading only:

```bash
prehole add https://api.example.com --recipe oidc --name reports --read-only
prehole login reports
```

Your browser opens, once. The identity provider has to know prehole:
[what to ask for](guides/single-sign-on.md#the-client-at-your-identity-provider).

No such API at hand? GitHub does nicely, and the rest of this page works with it:

```bash
prehole add https://api.github.com --recipe github --name github --read-only
```

It asks for a token without showing it. The token goes in a file only you can read, never in
your shell history.

## 3. Point a tool at it

```bash
prehole exec reports -- claude "What changed in this week's report?"
prehole exec github -- gh repo view cli/cli
```

`exec` starts the proxy if it is not running, gives the command what it needs in its environment,
and says afterwards what the command did.

To set up a whole shell instead, leave `prehole` open and run this in another terminal:

```bash
eval "$(prehole env github)"
gh api "$GITHUB_API_URL/user"
```

No `gh`? Every proxy also sets plain `PREHOLE_` variables. The *connect* tab shows them with a `curl` command, for your shell.

In PowerShell: `prehole env github | Out-String | Invoke-Expression`.

## 4. Watch

Back in `prehole`, requests fall into the hole as they happen.

| Key | |
| --- | --- |
| ++enter++ | dig in: a proxy, then a request, then its bytes |
| ++esc++ | climb back up |
| ++space++ | open or shut a proxy, at once |
| ++r++ | read-only on or off |
| ++c++ | copy the connection settings |
| ++n++ | new proxy |
| ++question++ | everything else |

Close it whenever you like. Everything is saved, and as long as a sign-in is still valid the next
start picks up where you left off.

## Next

- [An API behind single sign-on](guides/single-sign-on.md): any API, for tools that cannot sign in
- [AI agents and other tools you half trust](guides/ai-agents.md)
- [GitHub, OpenAI and Anthropic](guides/tools.md)
- [Running prehole on Windows with WSL and containers](guides/wsl-and-containers.md)
- [Share a proxy](guides/sharing.md) with a friend or a team
- [Prefect behind single sign-on](guides/prefect.md)
- [Every setting](reference/configuration.md)

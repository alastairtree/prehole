# AI agents and other tools you half trust

An agent that can run `curl` with your API key can do anything you can. Prehole gives it an address
instead of a key, and you decide what that address lets through.

```bash
prehole add https://api.example.com --recipe oidc --name reports --read-only
prehole login reports
prehole exec reports -- my-agent "summarise this week's report"
```

That is [an API behind single sign-on](single-sign-on.md); one with [a key](tools.md) works the same way. The agent gets
`PREHOLE_URL` and a throwaway password. It never sees the token: not in its environment, not in its
arguments, and not in a response that echoes it.

## Tighten the leash

Start with read-only, then narrow it to the paths the job needs:

```bash
prehole read-only reports on
prehole allow reports '/reports/**'
prehole deny reports '/reports/*/salaries/**'
prehole test reports GET /users/42             # would this be let through? why?
```

A refused request never leaves your machine. The agent gets a `403` that says what refused it, so
it can adapt instead of retrying.

Rules are explained in [Rules](../reference/rules.md).

## Watch what it does

Open `prehole` next to the agent. Every call goes past as it happens. ++enter++ on one shows the
whole request and response, and ++x++ refuses calls like it from then on.

Afterwards the access log has the lot:

```bash
prehole logs reports --denied
```

`prehole logs reports --clear` deletes them when you are done.

Turn on full capture to keep bodies too, as a HAR file that browser developer tools can open:

```bash
prehole set reports logging.bodies=true
prehole logs reports --har -o investigation.har
```

## What this does and does not protect

Prehole takes the credential out of the tool's hands and limits what the tool can do *through
prehole*. It is not a sandbox:

- A program running as you can read your files, `~/.prehole/secrets` included. Run an agent you do
  not trust as another user or in a container, and give it only the proxy's address and its local
  credentials.
- A tool that also has network access can go to the backend directly. It has no credential there,
  but block it at the network if that matters.

How a container reaches prehole is in [Running prehole on Windows with WSL and containers](wsl-and-containers.md). Keep the
local credentials on, and use HTTPS if the network in between is not yours.

# AI agents and other tools you half trust

An agent that can run `curl` with your API key can do anything you can. Prehole gives it an address
instead of a key, and you decide what that address lets through.

```bash
prehole add https://api.github.com --recipe github --name github --read-only
prehole exec github -- my-agent "summarise the open issues"
```

The agent gets `GITHUB_API_URL` and a throwaway credential. It never sees the token: not in its
environment, not in its arguments, and not in a response that echoes it.

## Tighten the leash

Start with read-only, then narrow it to the paths the job needs:

```bash
prehole read-only github on
prehole allow github '/repos/my-org/my-repo/**'
prehole deny github '/repos/*/*/actions/secrets/**'
prehole test github GET /repos/other/repo      # would this be let through? why?
```

A refused request never leaves your machine. The agent gets a `403` that says what refused it, so
it can adapt instead of retrying.

Rules are explained in [Rules](../reference/rules.md).

## Watch what it does

Open `prehole` next to the agent. Every call goes past as it happens. ++enter++ on one shows the
whole request and response, and ++x++ refuses calls like it from then on.

Afterwards the access log has the lot:

```bash
prehole logs github --denied
```

`prehole logs github --clear` deletes them when you are done.

Turn on full capture to keep bodies too, as a HAR file that browser developer tools can open:

```bash
prehole set github logging.bodies=true
prehole logs github --har -o investigation.har
```

## What this does and does not protect

Prehole takes the credential out of the tool's hands and limits what the tool can do *through
prehole*. It is not a sandbox:

- A program running as you can read your files, `~/.prehole/secrets` included. Run an agent you do
  not trust as another user or in a container, and give it only the proxy's address and its local
  credentials.
- A tool that also has network access can go to the backend directly. It has no credential there,
  but block it at the network if that matters.

How a container reaches prehole is in [Windows, WSL and containers](wsl-and-containers.md). Keep the
local credentials on, and use HTTPS if the network in between is not yours.

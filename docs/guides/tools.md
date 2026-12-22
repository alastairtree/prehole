# GitHub, OpenAI, Anthropic

These recipes know the service's address, how it wants its key, and which variables its tools read.
The tool gets a local key; prehole swaps it for the real one on every request.

| Recipe | Variables it sets | Tools |
| --- | --- | --- |
| `github` | `GITHUB_API_URL`, `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN` | the `gh` CLI, GitHub's SDKs |
| `openai` | `OPENAI_BASE_URL`, `OPENAI_API_KEY` | OpenAI's SDKs, and tools built on them |
| `anthropic` | `ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY` | Claude Code, Anthropic's SDKs |

```bash
prehole add https://api.github.com --recipe github --name github --read-only
```

It asks for the token without showing it.

## Two ways to use one

Set up a whole shell, then use the tool as usual:

```bash
eval "$(prehole env github)"
gh api "$GITHUB_API_URL/user"
```

Or run one command, with nothing to set first:

```bash
prehole exec github -- gh repo view cli/cli
```

The *connect* tab shows both for each recipe, ready to copy, for PowerShell, bash, zsh and fish. ++t++ switches
between the tool and plain `curl`, and ++o++ to the next shell.

Each recipe's variables need one way of signing in to prehole: the username and password for Prefect,
the key in its usual header for the others. If you change that in *settings*, the tab says so and
shows `curl` only. Signing in with *nothing* works with all of them.

## The gh CLI

`gh` has no setting for another address on plain HTTP. In a shell set up with `prehole env`, only `gh api` with a full address,
as above, goes through prehole. Every other command would go to GitHub itself, with a key that GitHub refuses.

`prehole exec github -- gh ...` can do more, because it sets things for `gh` alone: `gh repo view`, `gh pr list -R owner/repo`,
`gh issue create` and the rest all go through prehole. It sets `HTTP_PROXY` and `GH_HOST`, so in a
clone, name the repository with `-R`. The proxy must listen on plain http, or `gh` has to trust its certificate.

Any other command, such as `prehole exec github -- claude`, gets only the variables in the table, because `HTTP_PROXY` would
break its other calls. A `GH_TOKEN` of your own is kept from it. In there, `gh api "$GITHUB_API_URL/user"` works, and so
does `prehole exec github -- gh ...`.

### Read-only

Most `gh` commands read with GraphQL, which is a `POST`. The recipe's rules let a `POST` to `/graphql` through in read-only
mode when it holds nothing but queries. A mutation is refused, and so is anything prehole cannot
be certain about. [How that works](../reference/rules.md).

A GitHub proxy made before prehole 0.3 does not have that rule. Prehole does not loosen rules by itself; the *rules* tab offers it, and ++plus++ adds it.

## Your own variables

A tool that reads another variable? Add it in *settings*, *variables for tools*, or:

```bash
prehole set github 'client.env.MY_GITHUB_URL={url}'
```

[What values may hold](../reference/configuration.md#client).

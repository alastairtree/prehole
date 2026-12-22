# Share a proxy

You worked out the address, the sign-in, the rules and the variables. Nobody else has to. Press ++s++ on a proxy, send
the link, and your friend has the same one a minute later, signed in as themselves.

![A share link, ready to paste in a chat](../assets/shots/share.png){ .shot }

None of your passwords, keys or tokens are in it.

## Send it

=== "Terminal"

    ++s++ on a card shows the link. ++c++ copies it.

=== "Command line"

    ```bash
    prehole share reports                        # a link to paste in a chat
    prehole export reports -o reports.toml       # the same, as a file to read or commit
    ```

The link *is* the profile, packed small. No server is involved, it does not expire, and it works offline.

## Receive it

=== "Terminal"

    ++n++, then *import from a friend*. Paste the link, or give the path of a file.

=== "Command line"

    ```bash
    prehole import 'prehole:eNotjsFqw0AM…'
    prehole import reports.toml
    ```

    `-y` adds it without asking.

Prehole shows what the profile does before anything is saved:

![An import, with where it goes, how it signs in, and what to watch out for](../assets/shots/import.png){ .shot }

Then it asks for what only you can supply: it opens the browser to sign in, or asks for the API key.

## What is in it

| Travels | Stays with you |
| --- | --- |
| The name and the backend's address | API keys, passwords and client secrets |
| How to sign in: provider, client ID, scopes | Tokens, and who you are signed in as |
| Headers, with `{secret:NAME}` where a key goes | The keys themselves |
| Rules, and whether it is read-only | The local user name, password and key: each copy gets new ones |
| Variables for tools | Logs of what was sent |
| The ssh machine to send through, such as `me@server` | ssh passwords and private keys |

A link is packed, not encrypted: whoever has it can read the addresses and rules. That is fine in your team's chat, and
worth a thought before a public one. An ssh tunnel holds your user name there, so tell your friend to change it.

A key typed straight into a header would travel, so prehole does not allow that: it asks you to write `{secret:NAME}`
instead.

## Before you import one

A profile decides where your requests, and the token you sign in for, are sent. So read the summary, and import only
from people you know. Prehole points out what matters: another host that gets your token, unencrypted `http`, a
certificate that is not checked, a machine it sends through, variables it sets for your tools.

It leaves out what a profile from someone else should never set: a variable that could run code or send a tool
somewhere other than this proxy.

If the local port is taken, or a proxy with that name exists, the new one gets another. Nothing of yours is replaced.

## For a whole team

Commit the file next to the code that uses it:

```bash
prehole export reports -o tools/reports.prehole.toml
```

and put two lines in the README:

```bash
prehole import tools/reports.prehole.toml
prehole login reports
```

Now a new colleague, a new laptop or a dev container is two commands away from an API behind single sign-on. The file
is plain [TOML](../reference/configuration.md), so a change to the rules shows up in review like any other.

An import is a copy. When the file changes, import it again and remove the old one with `prehole rm`.

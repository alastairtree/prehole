# The terminal

```bash
prehole
```

![Requests falling through three proxies](../assets/demo.webp)

One idea runs through it: a request falls down a hole. You start at the surface, where every proxy
is a card. ++enter++ digs deeper: into one proxy, one request, then its bytes. ++esc++ climbs back
up. The top right corner says how deep you are: click it, or press ++w++, for a map of the levels. A click on a name
in the top left climbs there. What you typed is saved on the way up, and prehole asks first
if it cannot be.

![A map of the levels](../assets/shots/where.png)

Press ++question++ anywhere for the keys that work there, or ++ctrl+p++ to find any action by name.

## The surface

![Four proxies](../assets/shots/surface.png)

Each card reads from left to right as the request travels: your tool's local port, the hole, the
real backend. Dots are live requests, coloured by method. Below that are the last minutes, counts
per method, refusals, and the state of the sign-in.

When every proxy is shut, a board covers the hole:

![Every proxy is shut](../assets/shots/shut.png)

| Key | |
| --- | --- |
| ++space++ | open or shut the proxy. It takes effect at once |
| ++r++ | read-only on or off. The card says so while it is on |
| ++c++ | copy the settings a tool needs |
| ++l++ | sign in |
| ++n++, ++d++ | new proxy, or a duplicate of this one |
| ++e++ | its settings |
| ++s++ | a link to [share it](sharing.md), without secrets |
| ++delete++ | fill the hole in: remove the proxy |
| ++shift+d++ | open these docs |

## Traffic

![A live table of requests](../assets/shots/traffic.png)

The table follows new requests until you move up; ++f++ follows again.

++slash++ filters with plain words, in any order:

```text
post 5xx flow_runs
refused
```

++h++ opens an earlier day from the logs. The table works the same way there.

++shift+x++, or a click on *clear*, deletes every log of this proxy and starts its counters again. It says how much goes, and asks.

## Connect

![Variables and commands for the gh CLI](../assets/shots/connect.png)

Everything a tool needs, ready to copy with a key or a click: the variables, one line that sets them all in your shell, a command
to try, and the same in one go with `prehole exec`.

++t++ switches between the recipe's own tool (`gh`, `prefect`, ...) and general `PREHOLE_` variables with `curl`. ++o++ switches
the shell: PowerShell, bash / zsh, fish or a `.env` file. Prehole on Windows and the shell in WSL? See
[Running prehole on Windows with WSL and containers](wsl-and-containers.md).

## One request

![Request and response side by side](../assets/shots/request.png)

Credentials are masked here as everywhere. ++y++ copies the call as `curl`, going through the proxy.
++x++ refuses calls like this one from now on, ++a++ allows them, and both show the rule first.
++p++ sends it again. ++b++ shows the bytes.

!!! note
    Bodies are kept for as long as prehole runs. To keep them in the logs, turn on full captures in
    the settings.

## Backend sign-in, or backend credentials

![Token age and what is left of it](../assets/shots/signin.png)

Who you are, how long the token lasts, and when the session ends for good. Prehole renews the token
by itself. ++u++ does it now.

For a backend with an API key, the same tab shows which headers carry it, and takes a new value.

## Rules

![Editing rules and trying one](../assets/shots/rules.png)

Edit the lists, then type a request under *try it* to see what would happen to it, and which rule
decides. [How rules work](../reference/rules.md).

## Settings

![Settings](../assets/shots/settings.png)

Everything in the profile's file, saved and applied as you leave a field.
Each group names its table in the file, and
++k++ opens the [reference](../reference/configuration.md) at the setting you are on.

## Motion and colour

++m++ stops the animation, and `PREHOLE_MOTION=0` starts without it. Prehole fits in 80×24 and
looks its best at 120×36.

It uses true colour where the terminal is known to have it, Windows Terminal with WSL included, and 256 colours elsewhere.
Inside tmux and screen it uses 256.
If it guesses wrong, set `PREHOLE_COLORS` to `truecolor`, `256` or `16`.

## The exploration guide

There is more to find. ++shift+f++ opens the *prehole exploration guide*: what you have found so far, and hints for the rest.
